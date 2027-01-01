# c2force: force c2's register, slot, scratch-pick and schedule choices, as an oracle (ticket T32, milestones 1 to 4)

`tools/c2force.py` compiles a function with the traced c2 twice: as it is, and with directives that make
ChoosePhysReg give named values the registers you ask for. The question it answers is **"with these registers
forced, does the rest of the function match?"** Rules carry **[C]** (read in the code, or seen in a traced compile)
or **[I]** (inferred).

**Forced output is never a match.** A match is stock cl compiling the source to the original's bytes. A forced
listing comes from a patched c2 and is an oracle only: it says the forced choices are enough to reach the original's
code, not that a source exists that makes stock c2 choose them. Every c2force run ends with a note saying so. Do not
submit or land a forced build as a match.

## Quick start

```sh
# force i into esi (and see what else moves); check the forced program still computes the same
uv run tools/c2force.py --c2 15.00 tests/data/c2force/force.c --func sum --force reg:i=esi \
    --run tests/data/c2force/driver.c
# the oracle on a near-miss: derive the directives from the original's listing (regmap) and score the result
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00924bd0 --asm-vs 00924bd0.s -- /O2 /MD /Gy /TP /GS-
uv run tools/c2force.py --hookchk          # offline: every build's decision point in its pristine c2.dll
# every kind (registers, slots, scratch picks, issue order) derived from retail, the set written to a file to keep
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00fe49e0 --asm-vs 00fe49e0.s --write-directives f.c2force -- ..
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00fe49e0 --asm-vs 00fe49e0.s --directives f.c2force -- ..
uv run tools/c2force.py --c2 15.00 tests/data/c2force/slots.c --func swap --force slot:a=-4 --force slot:b=-8
uv run tools/c2force.py --c2 15.00 tests/data/c2force/sched.c --func args --force 'order:0:4<2' --force scratch:t134=edx
```

Options: `--force reg:VAR=REG` (VAR `k0` / `k-1`: a constant's web, section "Constants") / `slot:VAR=OFF` /
`scratch:tN[#k]=REG[:keep]` / `order:R:L1<L2[<..]` / `corder:A<B[<..]` / `cwidth:VAR=N` / `csplit:VAR` / `cjoin:A,B`
("Frame elements") / `swap:K` / `fpreg:VAR=st|mem` (repeatable; these two: "x87" below) /
`sswap:A,B` / `spill:VAR` / `pad:OFF=N` (test only; these three: "Slot pairs, spill, pad" below),
`unspill:VAR` (a web c2 spilled for a benefit <= 0 kept in a register; "Constants" below),
`hold:R:L1<L2[<..]` ("Schedule" below), `prio:VAR=first|last|before:OTHER|after:OTHER|N` (Color's pop order,
"Pop order" below), `riscify:K=REG|none` (13.10's Riscify, "Riscify" below), `dest:K:1|2` / `dest:list` (13.10.3052, "The two-address
destination" below), `tailmerge:L<a>,L<b>=on|off` / `codemotion:L<a>=on|off` / `blockmove:` /
`headmerge:` / `ftail:` / `crossjump:SITE=off` / `flowlog:` ("Flow" below), `inline:[CALLER,]PATH=yes|no` / `inlinelog:` ("Inline
decisions" below),
`--derive KINDS` (with `--asm-vs`, default `inline,dest,swap,reg,prio,slot,colour,unspill,scratch,order,fpreg,spill`; `prio` under its guard ("Pop order"), `riscify` opt-in ("Riscify"); given with `--directives` /
`--force` it
derives a second round on the compile forced with them; cl 17.00 x64: the kinds `inline,reg,slot,colour` only, in that
order, no second round; cl 17.00 x86 (c2force17.py): not taken, it compares with `--asm-vs` and derives nothing; tools/derive17.py derives there), `--write-directives FILE`, `--minimize`, `--directives FILE`
(the C2FORCE format below), `--asm-vs ORIG.s` (`--asm-func DEC`, default: the decorated name c2 compiled), `--run
DRIVER.c`, `--keep DIR` (without it every directory of the run is temporary and goes when the command ends; `--slim`: each trial compile's trace log deleted once read, only `base/` and `forced/` keep theirs; C2FORCE_SLIM=1 the same), `--c2 BUILD`, and cl arguments after `--`. A derive trial that crashes c2 (C1001) is a failed trial, not the end of the run: `# trial crashed c2 ...` names its directive file, no search keeps its lines (--json `trial_crashes`); a crash in the base or the final forced compile still ends the run (exit 2). M&B NavData::find_path 0x4b6b40 (13.10.3052): `fpreg F df+8#2 st` with other lines jumps to address 0 inside c2's register allocation, in some hook layouts only; root cause not found. A trace log past C2TRACE_MAXLOG_MB (default 4096) ends with `# log cap reached` and its compile is stopped (exit status 194): one fpreg trial of M&B Agent::shoot 0x44e2b0 left c2 looping until its log was 33 GB; in a derive search that is a failed trial like a crash. Every traced compile's log ends with up to four `# exception CODE at ADDR ... seq N` lines for exceptions raised outside c2trace.dll (a vectored handler that only records; subtract the log's base delta for a c2 VA). A disk under C2_MIN_FREE_GB (default 2) free stops every traced compile with `# ERROR disk full` (exit 28) before and after it runs, and a trace log cl wrote without its closing line is an error: a full disk truncates output without one (M&B's RunPod run, 26 garbage rows). Compiles run locally (a compile server's
c2trace.dll may predate the force code).

`--write-directives FILE` is rewritten after the forced compile without the directives that did nothing there
(refused, or not reached: each keeps c2's own choice, so the forced object is the same without them), which stay in
the file as `# dropped` comments; a check that requires every directive applied then passes on the file as written.
When the forced code is the original's, a directive applied only in part (an order chain with a refused pair, a
PARTLY fpreg or spill) is left out or trimmed to the part that applied, re-verified by a forced compile ("Deriving
from the original" below).
`--minimize` (x86, with `--asm-vs` and `--write-directives`, when the forced code is the original's) then leaves out
every directive the match does not need, one forced compile per trial, and shortens each order chain node by node
(Spore 00fe49e0: 5 derived lines -> 4, the two chains 4 and 16 nodes -> 2 and 8; replayed, bdiff 0), repeated to a
fixed point (section "The derive as a tool" below). The derive's other options, for a program that runs it: `--json
FILE`, `--rounds N`, `--revise`, `--target upstream4`, `--force-eligible`, `--budget SEC`, `--jobs N`, and the exit
statuses (0 match, 4 not eligible, 5 stuck, 6 target, 7 REVIEW: "The derive as a tool", "Return values" and "Register
arguments at a call" below).

**A bdiff-0 row is not an equivalent when the verdict is REVIEW (exit 7).** Our source returns void (or a narrower
type) where the forced code and retail leave a value in eax (edx:eax; x64 rax / xmm0) that a forced choice put
there: the bytes match, but our source may lack a return value retail has ("Return values" below). Or our callee
takes nothing in ecx / edx (x64 rcx, rdx, r8, r9, xmm0..3) where the forced code and retail's call leave a value a
forced choice put there: retail's callee may read an argument ours lacks ("Register arguments at a call" below).

## What runs in Rust

The analyses of tools/c2force.py that need no compile are the Rust engine's (`cargo build --release` in tools/c2rs;
tools/c2rs/README.md). They run in the Python process (the extension module `c2scope_py`), or as `c2scope c2force CMD`:

| part | what it answers |
|---|---|
| `review` | the return-value and the register-argument review of a forced compile |
| `log` | every `# c2force` line of a trace log, read once into the tables each report and search asks for (x64's, the flow sites and the inliner's sites too) |
| `frame` | the slot, colour and colour-membership derives from the packer's snapshot and the original's offsets |
| `regs` | what the derive reads off a regs report: the rows a VAR names, the DLL's ordinals for `spill` / `fpreg` / `prio`, a prio line's number, the web holding a register, fpreg candidates, why a line was not reached |
| `sched` | the order derive's chains: the chain of a wanted order, what it waits on in our DAG, the order closed over those predecessors, the `hold` lines worth a trial |
| `flow` | the flow derive's candidate flips from the sites c2 met |
| `text` | a directive file's lines as the DLLs read them, a `--target`'s limits, the call census of two listings (inline derive), a schedwant lever in words |
| `report` | the report's rows, one per directive from its events: reg (x86 and x64), slot, scratch, order / hold (the pairs that hold, each refused pair's reason), colour, pad, spill / unspill, fpreg, prio, riscify, dest, swap, the flow kinds and inline; which lines did nothing; the counts |
| `search` | the `--minimize` loop (which lines can go), the pair trials (moves that only help together) and the x64 slot and colour searches' greedy loop; each trial compile is a call back (x64: into Python). The x86 derive's other searches are crates/forcerun's `derive/` |
| `score` | tsweep.py's scores of two listings, used by every tool that ranks a variant: bdiff and its parts with the addend check, rdiff and its parts, regdiff |
| `score` (want `pads`, `diffkeys`, `residual`), `namemap`, regs op `mixed_note` | c2force's pad differences, the positions where our code differs, the report of what is left after forcing with its class, the frame element names of a directive file (`STEM#k`, renumbering), the note on a value with mixed votes |
| `report` ops `derive64`, `holder64`, `frame_desc64`, `frame_cmp64` | x64: the reg lines a register pairing gives, who holds a refused register, the frame read from the unwind codes and the comparison of two frames |
| `origrows64`, `hookchk` | the x64 original listing's rows; the installer's check of the x86 register point in the pristine c2.dll (decoded with iced-x86: the displaced bytes, the store of the colour, no branch into them) |
| `shrinkshape`, `frameshape`, `hookmore`, `branchscan` | the installer's checks (`--hookchk`): the instructions at each decision point of the pristine c2.dll are the ones the hook expects, and no branch of .text lands in the displaced bytes |
| `readmore` | a directive file's kinds other than `reg`, and the check of each line |
| `wantsof`, `unspillvotes`, `spillvotes` | regmap's votes as the reg derive's wants; the values the original keeps in a register or in memory where ours does not |
| `unwind64` | an AMD64 object's .pdata and unwind codes |
| `flowdist` | how near each flow candidate's sites are to the code that differs |
| `noops`, `inlinecands`, `resolvepad` | which directives did nothing in a compile (read from its log), the inline derive's candidate order, the colour a `pad` line grows |
| `c2scope opsites` | the swap derive's reading of the original's operand orders |

The x86 run itself is the engine's too (crates/forcerun; `tools/c2force.py` starts `c2scope c2force run`): the base and
the forced compile, what became of each line, `--write-directives`, the trimming of lines applied in part, `--minimize`,
`--stable-names`, `--run`, `--target`, both reviews, the pads and what is left, the verdict, the exit status and `--json`;
the derive (`derive/`: one file per group of kinds, `search.rs` the greedy and the pair search, `check.rs` what leaves out
derived lines that make the code worse, `regions.rs` the score by region); and the runs made of runs: `--rounds` and the prio
guard (`c2force::kinds` has the names `--derive` takes).

What an x86 run still starts in Python, each a tool of its own: tools/c2fask.py for a derive's reading of the original's frame
(c2slots), issue order (schedwant) and operand sorts (opsites); tools/c2ffollow.py after a derive that ends short; the helper
for `--ltcg`. `--cheap` has no effect there: a trial compiles the whole unit. The x64 run (cl 17.00) and `--hookchk` are Python
(tools/c2force.py), over the analyses above.

There is no other code for these: without the engine c2force.py stops and says how to build it. tests/c2force_saved.py
asks the engine the saved questions of tests/data/c2force/saved.json.gz, tests/opsites_saved.py the saved bundles;
after a wanted change of an answer, `--update` takes the new ones (read what it prints first). tests/c2force_e2e_saved.py
runs the tool on 166 cases of five builds (derives, replays, minimize, reviews, refusals) and compares the exit status, the
verdict line, the written file, the report's rows and the record with the saved ones.

## Where the hook sits, per build, and why **[C]**

ChoosePhysReg (regalloc.md section 4) is the only place a Color web gets its register: it computes weights, walks
`_RegOrders[class]`, keeps the lowest-weight register of the web's avail set (`best`), then writes
`gr.color = &_RegSym[best]` (+0x10), frees the avail set, records `best` in the blocks' bit vectors (+0x54, +0x40,
+0x44) and gives `best` as a preference to the uncoloured copy partners (`_UpdatePrefsBv`). Color then calls
UpdateAffectedGlobregs, which removes `gr.color` from every neighbour's avail set. So the one point to change the
choice is **after the pick loop and before the color write**: everything downstream (block records, partner
preferences, neighbours' avail sets, RewriteAsReal) then sees the forced register, exactly as if c2 had picked it.

| build | `at` (the hook) | web `gr` | where `best` is (all written) | `_regAvail` | displaced instructions |
|---|---|---|---|---|---|
| 14.00.50727.762 | 10b14e1a | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 10d0f9f0 | `mov eax,[esp+0x20]; lea edx,[ebx+ebx*2]` |
| 15.00.30729.1 | 510671d1 | `[ebp+8]` | `[ebp-4]` | 51255a3c | `mov eax,[ebp-4]; lea ecx,[eax+eax*2]` |
| 13.10.3077 | 107834a8 | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 108a7b18 | `mov eax,[esp+0x20]; mov edx,[eax+0x20]` |
| 13.10.3052 | 10785e1a | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 108a7b14 | the same bytes as 3077 |

Each `at` is the join after the loop (the target of the "no register order" branch and the loop's fall-through);
the displaced instructions run after the DLL wrote the new `best`, so the `lea` that indexes `_RegSym` already reads
it. 15.00 builds an ebp frame in ChoosePhysReg and keeps `best` only in memory; 14.00 and 13.10 keep it in ebx and
spill it to `[esp+0x10]` for the code after the block loop. `_regAvail` was read from `CmdAdjustIntRegAvail` (14.00
10c23320, 15.00 511f8aa0) and from `CmdGetNumIntRegs` on 13.10 (3077 10780718, 3052 10784904: `mov eax,[regAvail+4]`).
3052's `at` was found by the masked bytes of 3077's (one match). The table is `FORCE14` in c2trace.py and the key
`force.reg` of `tools/c2builds/<build>.json`.

`c2force.py --hookchk` checks each build offline: at least 5 bytes of whole instructions at `at`, the
`mov [gr+0x10], reg` (the color write) within the next 12 instructions, and **no byte pattern anywhere in .text**
that is a rel8 / rel32 jmp, jcc or call into the displaced bytes (a conservative scan: it over-reports). All four
builds: ok.

## The directive file (C2FORCE)

c2trace.dll reads the file named by the environment variable `C2FORCE` when the trace config has an `fpoint` line
(c2trace.py writes it, with `set regavail`, whenever C2FORCE is set; c2force.py writes the file for you):

```text
reg  <FUNC>  <VAR>[#k]  <REG>     # comment
reg  _sum         i     esi       # FUNC as c2 names it: `_f` (C; `f` matches too), `@f@8`, `?f@@YAHH@Z`
reg  ?f@@YAHH@Z   k#2   ebx       # #k: only VAR's k-th colouring (a split value's pieces, in pop order)
```

VAR is the `regs` row name: the symbol's name without one leading `_`, else `t<key>` (temp), `local<key>`,
`param<key>`, `imm<key>` (c2regs.parse; the DLL computes the same name from the GLOBREG's symbol). REG is
eax..edi or xmm0..xmm7. **`VAR` alone hits every web of that name; `VAR#k` picks one** (the k-th ChoosePhysReg call
for that name, in pop order: the k-th row of `regs` with a register in its `->` column). Two webs share a name more
often than it seems: a variable declared in two scopes, a split variable's pieces, and every constant (`imm0`: the
regs rows of all constant candidates carry key 0). M&B 0x4c25e0 has two webs named `a`: `reg a edx` moves both
(aligned 21), `reg a#2 edx` the one the original has in edx (aligned 10).

**Scope numbers in frame element names** (slot, corder, cwidth, pad, csplit, cjoin; 2026-12-04). A block local or temporary is named with its scope number as the listing prints it (`_pi2$135317`), and that number counts every scope of the translation unit before it: an edit to a header or to an earlier function shifts it (M&B WinMain 0x4d9450: 2d18859b's header change moved every number by -30, and the landed corder line was refused `missing`). When no element of the function has the name exactly and exactly one has its stem (`_pi2$`), the DLL takes that element and logs `renumbered`; c2force prints `# renumbered OLD -> NEW` with the report (update the file). Two elements with the stem: the DLL leaves the name; c2force.py pairs them by order or names the candidates (next paragraph).

**Names that survive an edit: `STEM#k`** (x86, cl 13.10 / 14.00 / 15.00 through c2force.py; slot, sswap, cjoin,
csplit, corder, cwidth; 2026-12-30). When several frame elements share a stem (two block locals named `it`:
`_it$62639`, `_it$62683`), the DLL's own repair above does not apply, and declarations added before the function
break the file (`cjoin _cube$47715: missing (no frame element _it$62639)`). The spelling that survives:

```text
cjoin  ?f@@YAXXZ  _cube$47715  _it#1     # the first of f's elements named it, by scope number
csplit ?f@@YAXXZ  it#2                   # `_it#2`, `it#2` and `_it$#2` are the same
```

`STEM#k` is the k-th element (from 1) with that stem in the function, in the numeric order of the scope numbers
after `$`: a renumbering keeps the order, so the name still means the same local. A k the function lacks stops the
run: `c2force: no frame element _it#3; the function's _it elements: _it$62819 (#1), _it$62863 (#2): write _it#1 /
_it#2`. This is not the `VAR#k` of the register kinds below (a web's k-th sighting): a frame line's `#k` counts
elements.

- Where it is resolved: in c2force.py, on the slots snapshot the run already makes whenever a slot or colour line is
  given (the packer's own elements with the given swap / spill lines forced; no compile more), before any line
  reaches the DLL, which gets the current `_it$N`. The report says `# _it#2 -> _it$62863 (the 2nd of the 2 _it
  element(s) by scope number)` and then names the element by its current name. No c2trace.dll change, so nothing
  to reinstall; a directive file sent to the DLL by another tool (C2FORCE set by hand, c2force17, prove_layout)
  must use `stem$N` names.
- Old `stem$N` names keep working. One that no element has, its stem shared by several: when none of the file's
  names of that stem exists any more and the file names as many distinct ones as the function has elements of the
  stem, each takes the element of the same rank (`# renumbered _it$62639 -> _it$62819 (by order among the 2 _it
  elements; ..)`). Otherwise nothing is guessed (a file that names one of two cannot say which it was): `# no frame
  element _it$62639; the function's _it elements: _it$62819 (#1), _it$62863 (#2): write _it#1 / _it#2`, and the
  line is refused or not reached as before.
- `--write-directives` writes `STEM#k` for every element whose stem several elements share (`# F.c2force: 2 frame
  element name(s) written as STEM#k`); an element alone with its stem keeps `stem$N` (the DLL repairs that one).
  Comment lines (`# REFUSED: ..`) keep the names they had.
- An existing file: `c2force.py SRC --func F --directives OLD.c2force --stable-names NEW.c2force -- FLAGS` writes
  OLD with its frame names respelled (renumbered names repaired first, comments kept) and then replays as usual.
  Run it on the source the file still matches, or on a renumbered one whose names pair up by order.
- Limits: k counts the elements of the unforced packing with the file's swap / spill / prio lines; a `reg` or
  inline line that makes a same-named local a frame element (or takes one away) shifts k. Temporaries (`$T123`,
  `tv45`) have no stem and no `#k`. Not for x64 or cl 17.00 (`--force names:` lists those frames).

**One `#k` rule for every kind that takes it** (reg, x64 reg (NColor regions), scratch, fpreg, spill / unspill, prio; since
2026-12-01, audit B3): `VAR#k` is the k-th *sighting* of VAR in the function at that kind's decision point, counted
by every line of VAR whatever the line order and whether it applied; for each sighting the line whose `#k` it is
decides, else the first plain line (no `#k`) of that name. So `reg F i edi` with `reg F i#2 esi`, in either order,
gives the second colouring esi and every other edi; `i#1 edi` then `i#2 edi` reaches both webs (before, the DLL
counted a sighting only for the lines its loop reached and stopped at the first applied one: `i#2` after `i#1` was
never reached, and a plain line before a `#k` line took every sighting). A sighting is, per kind: a ChoosePhysReg
call (reg: the k-th `regs` row of the name with a register, pop order, what `colourings()` lists), an NColor region
(x64), a RegAssign pick of tN (scratch: `c2trace.py scratch` numbers them), an FPAddToPriorityList insert (fpreg,
13.10; on 14.00 / 15.00 a SpillObvious look at a class-1 web) and a SpillObvious look (spill). For fpreg and spill c2force writes the k of the `regs` row (pop order, as for reg) and
translates it to the DLL's count (`dll_line`: fp_ordinals, spill_ordinals), so in a file `#k` means the regs row
everywhere. A constant's lines count per name (`k0#2` the second sighting of the zero, `imm0#2` of any constant).
`slot`, `corder` / `cwidth`, `csplit` / `cjoin` take no `#k` (`@IDX` names a frame element), `swap FUNC K` counts
the function's operand sorts and a flow site's `L<a>#k` its k-th site of that pair: neither depends on the lines; an
`inline` line's `CALLEE#k` counts the sites with the same chain of enclosing sites ("Inline decisions"). `prio`
counts as `spill` does (regs rows, translated to SpillObvious looks); `riscify FUNC K` numbers GetReg calls, no name.

**Name limits** (the same in the DLL, FNMAX / VNMAX, and in c2force.py, FUNC_MAX / VAR_MAX): a FUNC of up to 4096
characters, cl's own limit for a decorated name (1023 until 2026-12-24; std::map members pass 1,100), a VAR of up to 255
(each name of a corder chain too), and the trace's logged strings up to 4096 (they were cut at 79: c2force then needed the full name as `--func`; a log of an older DLL
still cut at 79 is completed from the listing). A longer FUNC or VAR is one `bad` line (`# c2force N bad (FUNC longer
than 4096 characters)` / `(a VAR longer than 255 characters)`), never a name cut short that silently matches
nothing; c2force stops on such a line before compiling. Tests: tests/probes/c2force_dll_names.py
(tests/data/c2force/longname.cpp, a 279-character name, and one of 1,600). A c2trace.dll installed before that date still
stops at 1023; c2force on 17.00 then says to install it again (`C2_BUILD=... uv run tools/c2trace.py install`). The other kinds, `slot`, `scratch` and `order`, are sections below. The ccache key includes the
file's text. Every kind has its own table in the DLL (512 lines a kind, 2048 slot lines, 256 names a corder
chain); a line past a limit is `bad`, never cut, and a directive never makes c2 crash ("Mount & Blade F16
papercuts" below: the reg table read past its end before).

Each sighting is a comment line in the trace log (the event parsers skip `#` lines):

```text
# c2force 0 applied _sum i web 8 gr 1a2b3c #1 eax -> esi avail eax,ecx,edx,ebx,ebp,esi,edi
# c2force 1 refused _sum a web 5 gr 1a2b80 #1 ebx want eax avail ebx,ebp fl5 c: interferes (...)
# c2force 3 same ...                           (the compiler's choice already)
```

A directive with no line was **not reached**: c2force says why from the unforced compile's `regs` report (no web of
that name; a parameter or local `regs` lists under "not in the table" with its reason; webs that were all spilled or
deferred; `#k` beyond the number of colourings).

## Legality: what is refused, and how each rule is checked **[C]**

Checked in this order at the hook, against the web being coloured; a refusal keeps c2's own pick.

| reason | check | why it is the right test |
|---|---|---|
| `class` | REG's class (int 1..8, XMM 0x54..0x5b) differs from c2's pick's | the pick is always in the web's class |
| `reserved` | REG is esp, or `_regAvail[REG] == 0` | `_regAvail` is what CmdAdjustIntRegAvail leaves for this function: ebx off when MdmWillUseEbxConservative (aligned frame, some EH), ebp off with a frame pointer (regalloc.md 2.1) |
| `byte` | GLOBREG fl5 & 0x80 and REG is esi, edi or ebp | the byte flag: the web is used as a byte operand; those registers have no 8-bit form. (c2's avail set already lacks them for such a web, `bytes` below, so this only names the reason) |
| `interferes` | REG is not in the web's avail SBV (+0x20; 64-bit chunks, 13.10 32-bit) | avail is the initial class set minus each call's kill set, the fixed registers defined in the range and the register of every coloured neighbour (regalloc.md 3.3): exactly the set ChoosePhysReg itself picks from |

Before any of these, the DLL checks that c2's own pick reads as a member of the avail set; if not (wrong offsets
for a build) it refuses with `layout` and forces nothing. For an `interferes` refusal c2force names the holder from
the forced compile's `regs` events: the earlier colouring that listed this web as a neighbour and got REG
(`t132 holds it (pop 2 ...)`), else "no coloured neighbour has it: a call, a shift count, a division or an argument
register in the web's range" (for eax/ecx/edx) or "a fixed use of REG".

The checks cover correctness, not reachability (ticket risk): a forced choice changes later choices the way a
real pick would (neighbours lose REG, partners prefer it), but no stock compile may ever make it.

## Validation

**Probes** (`tests/data/c2force/force.c`, `driver.c`; `tests/probes/c2force.py`, 9 checks, run by run_tests on the
current C2_BUILD). Identical results on **15.00.30729.1, 14.00, 13.10.3077 and 13.10.3052**:

- `sum` (the tracer demo; all weights 0, so the first free register in eax ecx edx esi edi ebx wins): `rasim need
  reg:i=esi` finds **no source edit** (76 single edits and 2,850 pairs tried; only the abstract `after:i:t` and
  `pref:i:esi`). Forced `i=esi`: **applied**. The listing is the unforced one instruction for instruction (28 -> 28)
  with exactly this renaming: i eax -> esi, t132 (a[i]) ecx -> eax, s edx -> ecx, t esi -> edx; n edi, a ebx and
  the `a[i]*k` temp in ebp unchanged; `push esi`/`pop esi` stay (esi still used). That is the cascade rasim predicted
  for `pref:i:esi` ("also moves: s edx->ecx, t esi->edx, t132 ecx->eax"): a downstream test of the model (ticket
  use 3). Same directives in one run: `a=eax` refused **interferes** (t132 holds eax, pop 2), `n=xmm0` refused
  **class**, `t=esp` refused **reserved**, `k=ebx` **not reached** (k's record was retired after pop 5), `zz=ebx`
  **not reached** (no such web).
- `bytes`: `c` (a byte stored with `mov byte ptr`) `=esi` refused **byte** (fl5 0x8c; its avail is eax, edx, ebx).
  `c=ebx` **applied**: bl holds c, the loop gains `mov al, bl` before and `mov bl, al` after `imul dl` (al is
  imul's fixed operand) and `push ebx`/`pop ebx` (19 -> 23 instructions). Correct code, only longer.
- `across`: `x` lives across two calls: `x=eax` refused **interferes**, no coloured neighbour (the call's clobber).
  With `/Oy-`, `y=ebp` refused **reserved** (the frame pointer).
- **Run-time equality**: for `sum i=esi` and `bytes c=ebx` the unforced and the forced objects are each linked with
  `driver.c` (stock cl and link of the same build) and run under wine: the 28 output lines (sum over 18 inputs with
  the global it writes, bytes over 5 lengths, across over 5 inputs) are equal, on all four builds.

**Real cases: is register choice the only difference?** The Spore rows of the lifter's static benchmark that
diffclass calls `regalloc` (same instructions, only registers differ; `work/lbench/spore/sb_nga_spore_o2_v2`, cl
15.00, 10 rows), each against retail's code (capstone of SporeApp's bytes), directives derived by regmap:

| VA | bytes | unforced bdiff | forced | oracle |
|---|---|---|---|---|
| 00924bd0 | 129 | 16 | `t1009=ebx` applied, `t219=edi` (already) | **bdiff 0: register choice is the only difference** |
| 00bf70b0 | 148 | 10 | `self=ebp` applied, `t1014=ebx` (already) | **bdiff 0** |
| 00fa5490 | 227 | 58 | `t1047=edi`, `t1017=edi` applied, 3 already | **bdiff 0** |
| 00bc17a0 | 130 | 16 | `t1006=edi` applied, `t1003=esi` (already) | 10: `a8` has mixed votes (not derived) and two RewriteAsReal temps differ |
| 00700ff0 | 81 | 6 | `a4=eax` applied | 34: the forced choice moved t1000 / t1018 the wrong way (t1000's votes are mixed): a second cause |
| 006a2c50, 007c55d0, 007d1140, 00a4a220, 0101b0f0 | | 2..12 | nothing derived | every differing value is a scratch pick (RegAssign rotation) or mixed: outside Color, so outside M1 |

So three of ten are now known to need only a register-choice change in Color (the inverse search, rasim
`need`/`want` on their snapshots, is the next step for each: for 00bf70b0 `rasim need reg:self=ebp reg:t1014=ebx`
lists source edits, e.g. `ref:a4:5` or `drop:self:1`, no other register moving; for 00924bd0 `need reg:t1009=ebx
reg:t219=edi` finds no single or paired source edit, only `before:t219:t1009` (a priority gap of 9) and
`pref:` / `noreg:` changes), two have a further cause, and five are scratch-pick
differences (`c2trace.py scratch --phase`, `rasim scratch`). Spore 0x00d473e0 (the ticket's first use, matched by
hand since with a named local) is also a scratch-pick case: the variant without the named local differs only in
scratch pick 3 (t139), which Color never sees. Files: `work/scratch/c2force/spore/` (batch.sh, batch.out).

## Limits

- `reg`: integer and XMM webs coloured by ChoosePhysReg only (scratch picks: `scratch` below; Riscify's register,
  13.10: `riscify`, section "Riscify"); x87 values are `fpreg` (stack or memory, "x87" below): FPColor's choice on 13.10, Color's class 1 on 14.00 /
  15.00 (pop order and benefit; the GF number and the mapper's stack slots are not choices); a regmap WANTS row for
  such a value is listed as skipped with its phase.
- `--asm-vs` without directives takes regmap's single-register WANTS rows and does not iterate: a forced choice can
  move other values (00700ff0), and a second round (regmap on the forced compile) is not run.
- Directives are keyed by name; a name shared by several webs applies to each (use `#k`; the derive does, below).
- A `reg` line changes only the register; the pop order that led to it is `prio` (section "Pop order"), a whole
  spill `spill`, and the splits follow from those (section "Pop order", "Splits"): one is left, InsertSplitPoints'
  cut of a web that still has a register free (and CmdReduceSplits' pruning, InitialSplitPoints), not forced. A forced
  compile can be a state no stock compile reaches (correct code, as the run checks show, but not proof of a source);
  prio_reach.c shows one forced order a source does reach, byte for byte.

## Constants: `reg FUNC k<value> REG` (Mount & Blade request 1, 2026-11-30)

**What the web is [C].** A constant used often enough (CmdIdentifyImmedCandidates in Globregs; isel.md 7.4,
immcand.md) becomes an *immediate candidate*: a GLOBREG whose SYM has kind 0xd and keeps a copy of the constant's
leaf at +0x28 (kind byte +8, 7 = ICONST; value +0x18). It goes through Spillcosts, the priority list and
ChoosePhysReg like any other web; the register it gets is loaded once per range (`xor esi, esi`, `or ebx, -1`,
`mov esi, 1`) and read by every use in it. So "the zero held in esi across the function" is an ordinary Color web,
and the `reg` hook already sits at its decision point on all four x86 builds (it is not LateGlobalOptimize's
known-zero register: that one only reuses a register that already holds 0, isel.md 11.2). What was missing was a
name: every constant's SYM key is 0, so its regs row (and the DLL's name) was `imm0` for the zero, the one, -1 and
every address constant alike, and regmap's IL name `k0` merged their votes (M&B 0x5261e0: `skip imm0: mixed votes
(edi->ebx:35 edi->esi:22 edi->eax:1)` mixed the zero with the constant 1). M&B's "k0 has no Color row" was this.

**Names.** `k<value>` names the webs of one integer constant, in decimal (`k0`, `k1`, `k-1`, `k1000`); `k0#2` the
second colouring of the zero (pop order, as for any `VAR#k`); `imm0` stays "every constant". The DLL reads the value
off the candidate's leaf (`fgrkname`; the same offsets on 13.10.3052, 13.10.3077, 14.00 and 15.00) and logs the line
under the name the directive gave. `c2trace.py regs` prints it after the constant (`imm0 imm ... = 0 (const, 4
bytes) k0`); c2regs.kname gives it, and c2force matches regs rows by either name (its not-reached reasons, `#k`
counts). Address constants (`&g`) have no value name: they stay `imm0` / `imm0#k`. Not on cl 17.00 (NColor, whose
candidates are c2ncol's names).

**Derive.** regmap reads the value off the web's load in the final IL (`edi=k0 <- 0` as `mov`, `xor edi, edi`, `or
ebx, -1`: regmap.name_constants) and names every later use of that register `k<value>` in layout order, so the
votes are per constant. When one constant has several webs that want different registers its votes are mixed; regmap
then splits them at each load (`k0@1`, `k0@2`: each stretch from one load to the next) and c2force searches: each
colouring `k0#k` with each register a stretch wants unanimously, one forced compile each (at most 8), kept when the
forced code comes closer (bdiff, then rdiff): `# k0 web search: 4 colouring(s) (edi edi edi edi), stretches want
ebx:35 esi:8`. regmap cannot tell which colouring covers which stretch (both are `edi=k0` in the final IL), hence the
search.

**Probes** (tests/data/c2force/force.c `consts`, 2 checks, the same on 13.10.3052, 13.10.3077, 14.00 and 15.00):
`reg k0 ebp` applied (ebx -> ebp), run equal; `k-1 esi` refused interferes (n holds it); `k7` not reached (no such
constant web) and `k0#2` not reached (one colouring); with the forced `k-1 ebp` listing as the original, the derive
writes `reg _consts k-1 ebp` and reaches bdiff 0.

**M&B rows** (13.10.3052, the slice sources of 2026-11-30, `--derive reg`; aligned bdiff / rdiff of the forced
listing against the original):

| row | before | after | what |
|---|---|---|---|
| 0x419a30 resmgr::save | 59 / 7 | 7 / 5 | `reg k0 ebp` (+ `i ebx`; t814 already edi): the zero in ebp as in the original; the 7 left are `cmp [esp+0x10], ebp` against our `mov eax, [esp+0x10]; test eax, eax` and a 1- against a 3-byte pad |
| 0x5261e0 Screen::tick | 2052 / 1033 | 1781 / 1016 | the search: `reg k0#1 ebx` (the zero after its reload at +0x1329, ebx in the original) and `k1#3 esi`. The zero before the reload wants esi: refused interferes, esi has a fixed use in that web's range (with `this` forced to ebp its avail set is edi alone), a use the original's code does not have there |
| 0x516ac0 Game::tick | 290 / 107 | 289 / 99 | `reg k-1 ebx` applied (eax -> ebx); the rest is the row's other causes |
| 0x47a800 Mission::build_interior | 169 / 86 | 160 / 85 | `reg k0 ebp` refused interferes (a fixed use of ebp in the web's range: the original's zero is `levels`, a variable reused as the zero, not a constant web); the 160 is the derive's other lines |
| 0x51d3a0 Game::solve | 552 / 420 | 552 / 420 | `k-1 edi` derived and dropped (worse, 655); k0 mixed with one vote each way |
| 0x404140 CD3DEnumeration::Enumerate | 0 / 0 | - | the slice already has the original's instructions aligned (nothing derived) |
| 0x4f66e0 ConvScreen::open | | | regmap: `k0 ebx:10 ok`: the zero's register agrees on today's slice; the differing values are `this`, `i`, `msg` (mixed votes) |
| 0x49d7f0 Interp::less | 143 / 64 | 129 / 64 (by hand) | the constant 1 is a web in ours too (`k1`, pop 12 of 12, ebx; the original's `mov esi, 1`), but regmap's final IL names no `=k` register in this function, so nothing was derived. By hand `reg k1 esi` is refused interferes (left holds esi, pop 2); with `reg left edi` too, local takes esi (pop 5): ours colours the constant last, the original before them (a priority difference: its uses or the loop weights, a source question). `left edi` alone: 143 -> 129 |

### `unspill FUNC VAR[#k]`: a web spilled for its benefit kept in a register (M&B F17 request 1, 2026-11-30)

**What turns a constant's web into immediates [C].** Not ChoosePhysReg: a constant web that never reaches it was
taken out before, by the same rule as any web (section "Spill"): Spillcosts gives it a benefit (+0x40), and a benefit
<= 0 sends it to SpillObvious (fewer than 2 references) or, at its pop, to SpillOrDefer (deferred once, then
spilled). A spilled immediate candidate has no home to read: each use keeps its immediate (`mov [esi+0x188], 0`). Its
regs row is `spill/defer`. The other two ways a constant leaves no register are not this: Color's FoldTooCheapDefs
folds a too-cheap def (a copy of memory or of a constant whose source nothing kills along the web) back into its uses
when the def passes CmdTooCheapDef and ComponentKilled, unconditionally under /O2 (`_Speed` skips IsFoldWorthIt: a
rule there, not a choice); and CmdSubstDef substitutes a def at allocation time (regalloc.md).

**Is keeping it a choice c2 makes legally? Yes, the mirror of `spill` [C].** The benefit is Spillcosts' estimate,
and a constant web with a positive benefit is coloured and loaded once per range by c2 itself: force.c's probe
`kzero` stores the zero twice (2 references, benefit 0: spilled, `mov dword ptr [eax], 0` and `mov byte ptr
[eax+12], 0`), a third store makes it benefit 1 and c2 keeps it in a register unforced (`xor ecx, ecx`). Keeping a
web in a register is correct code (Color's own path for every web worth one), so nothing is refused; a web for which
Color then finds no free register is split and spilled by Color, reported `REFUSED ... no register`.

**How.** At the spill point (SpillObvious' look at one web, the same hook and table key `force.spill` on 13.10.3052,
13.10.3077, 14.00 and 15.00; no new hook), an `unspill` line gives a web named VAR whose benefit is not positive the
benefit 1, the least positive one: SpillObvious and SpillOrDefer pass it by and its pop goes to ChoosePhysReg, so a
`reg` line for the same name now reaches it. A web with a positive benefit is left alone (`kept`: `applied ... benefit
already positive`). VAR is a regs name or a constant's `k<value>`; `VAR#k` the k-th web SpillObvious looks at (as
`spill VAR#k`, translated from the regs row; a constant's k-names counted per value). Log: `# c2force N unspill FUNC
VAR gr G web W nrefs R benefit B -> 1`. `spill FUNC k0` now names the constant by value too.

**The report.** A `reg` line on a name whose webs are partly spilled or deferred says so under its `applied` lines:
`(k0: 16 more web(s) of that name were spilled or deferred (benefit <= 0): no ChoosePhysReg call, so this line does
not reach them; `unspill k0` ...)`; one whose webs are all spilled is `not reached: k0 has 1 web(s), none coloured
(spill/defer): no ChoosePhysReg call to force; `unspill k0` keeps a spilled or deferred one`. Before, M&B 0x4f66e0's
`reg k0 ebx` printed two `already ebx` lines and nothing about the other 16 webs, which read as "no effect".

**Derive (kind `unspill`, after `reg`, in the default set).** Votes on the unforced listing: aligned instructions of
the same mnemonic and operand kinds (an immediate and a register both count as a value) where ours has an immediate
V and the original an integer register in the same position vote `k<V>` (read at the register's width: `0xff` against
`bl` is k-1). A constant with such votes and a spill/defer web in ours is a candidate; each (at most 3, most voted
first) is tried as `unspill FUNC kV` alone, then with `reg FUNC kV REG` (the voted register), one forced compile
each, kept when the forced code comes closer. Our relocated addresses read 0 and can vote `k0` falsely; the
compiles weed them out. Nothing is compiled when no candidate exists.

**Probes** (tests/probes/c2force.py `c2force_unspill_tests`, the same on 13.10.3052, 13.10.3077, 14.00 and 15.00):
kzero `reg k0 edx` alone not reached with the unspill hint; `unspill k0` + `reg k0 edx`: spill/defer -> edx (`xor
edx, edx`, the stores from edx / dl), run equal; the derive against the forced kzero writes `unspill _kzero k0`,
bdiff 0.

**M&B 0x4f66e0 (Rec1208::init_screen = ConvScreen::open) [C].** The premise came from the row's 2026-11-13 note
("ours has k0=edi and an immediate 0"). Today's source (unchanged since 2026-11-27) already has the original's
code there: `xor ebx, ebx` after `new NodeA`, `mov byte ptr [esi+392], bl`, the three `mov [esi+0x17c..0x184], ebx`,
the ten `cmp eax, ebx`; ours uses ebx for the zero at 66 instructions, the original at 68 (the two left are the
original's `lea ebx, [ebx]` pads). Two of the 18 k0 webs are coloured (pop 178, 6 references; pop 180, 33) and both
got ebx, which is what `already ebx` said; the 16 spill/defer ones are zeros the original also writes as immediates
(`mov dword ptr [esp+0x10], 0`). The `unspill` derive finds no candidate there. What is left of the row's 236 / 114
(192 / 123 with F17's set) is slot numbers, the hoisted `mov [esp+0x28], ebx` store's place, the frame size (0xd8
against 0xe0) and the x87 tan block (the 2026-11-18 notes), not the zero.

## Pop order: `prio FUNC VAR[#k] first|last|before:OTHER|after:OTHER|N` (2026-12-03)

```sh
# pop v ahead of w (v then takes the register w took); check the program
uv run tools/c2force.py --c2 15.00 tests/data/c2force/prio.c --func f --force prio:v=before:w \
    --run tests/data/c2force/priodrv.c
# the derive replaces a reg line by the pop order that explains it (kind prio, in the default)
uv run tools/c2force.py --c2 15.00 near.cpp --func F --asm-vs orig.s --derive reg,prio -- ...
```

`reg` forces the last of Color's decisions, the register ChoosePhysReg gives a web. Every web reaches it in an order,
and the order decides most of what `reg` lines force: ChoosePhysReg takes the lowest-weight register of the web's
avail set (all weights 0 for most webs: the first free one in `_RegOrders`), and UpdateAffectedGlobregs then takes
that register from every neighbour still in the list. Two webs that want the same register get it in pop order. So a
derive that finds `reg v esi` and `reg w edi` where c2 gave w esi and v edi usually needs one choice, not two: v
popped before w.

**What there is to choose [C].** Color's list is sorted by InsertInList: **prio** (+0xc, signed, descending), then
**defOrd** (+0x44, unsigned, descending), a full tie going to the later insert (regalloc.md 3.4; one compare on all
four x86 builds). prio is Spillcosts' sum of reference costs times the block's pressure and weight, less the pressure
of the blocks the web lives through unreferenced (regalloc.md 3.2): a heuristic number. The list is built at three
places, each after Spillcosts and SpillObvious: OrderGlobregs (the first pass of a class), InsertNewGlobregs (every
split round's pieces) and BetterToDefer's re-queue (a foldable def, at min(component prio) - 1). Deferred webs (benefit
<= 0) go to a tail ordered by benefit (InsertByBenefit, which overwrites prio with a neighbour's).

**Legality [C for the mechanism, argued for reachability].** Color is correct for any list order: each pop tests the
web's own benefit (SpillOrDefer), its foldability (BetterToDefer) and its avail set (HandleCurrUncolorable), all
against the state the earlier pops left, and every colouring removes its register from its neighbours. No check of
c2's looks at the order itself, so no order is refused as illegal, and a forced order goes through every test a
stock pop does. Reachability: prio is a weighted reference count, so another source (more references, in blocks of
higher pressure or in a loop) raises it; the probe below shows a source whose stock compile is the forced one byte
for byte. That is evidence for the kind, not a proof for every forced order (a forced prio can sit where no reference
count reaches, as a forced register can): a forced build is still an equivalent, never a match.

**Where, per build [C].** The spill point (section "Spill": SpillObvious' look at one web, `mov edx, [gr+0x24]; cmp
edx, 2`), after Spillcosts gave the web its prio and before OrderGlobregs / InsertNewGlobregs insert it, for the first
pass and every split round. The DLL sets +0xc there, so the insert, BetterToDefer's min, InsertByBenefit's copy and
every later step read it as Spillcosts' number. 13.10.3052 10784210, 13.10.3077 10782b10, 14.00 10b115b2, 15.00
51063b42 (`force.spill`; `--hookchk` checks the point). x86 only: 17.00's NColor has no priority list of this kind
(its candidates are ordered by NColPrioritizeCandidates; the region's register is `reg` there).

**Directives.** `--force prio:VAR=MODE` or a file line `prio FUNC VAR[#k] MODE`:

| MODE | the DLL sets | |
|---|---|---|
| `first` | 0x7fffff00 less the line's place among the prio lines | popped first in its list; several `first` lines pop in file order |
| `last` | -0x7fffff00 less the line's place | behind every web Spillcosts costed (a deferred web's copied prio still sorts by benefit) |
| `before:OTHER[#k]` | OTHER's prio + 1 | VAR pops right ahead of OTHER (above it and every web between them) |
| `after:OTHER[#k]` | OTHER's prio - 1 | VAR pops right behind OTHER |
| `N` | N | an explicit priority |

`before:` / `after:` are resolved by c2force on the unforced compile's pops (the regs rows: OTHER's prio at its first
pop) and sent to the DLL as a number, only for VAR's first pop (`VAR#1`, its SpillObvious look as for `spill`): a
web cut before its pop was costed in an earlier pass at another pressure and keeps its own prio. When the unforced
order already has VAR there, the line is sent as `same` (the web is logged, nothing changed). VAR, OTHER: `regs` row
names (`k<value>` for a constant, as for `reg`); `#k` counts regs rows (pop order), translated to the k-th
SpillObvious look as for `spill` (the `#k` rule above). The x87 class on 14.00 / 15.00 is Color's class 1 and is
reached too (`fpreg st` is `prio first` plus a benefit of at least 1); on 13.10 x87 values are FPColor's (`fpreg`).

**Report.** Log: `# c2force N prio FUNC VAR gr G web W nrefs R benefit B prio P -> Q #k`. Per line:

- `applied (web W prio P -> Q): pop a -> b; registers ... -> ...`: VAR popped at the forced prio (first / last / N),
  or ahead of / behind OTHER in the forced compile;
- `applied ... the unforced order already has it` (counted applied, as `reg`'s `same`);
- `REFUSED` before compiling: OTHER (or VAR) has no pop in the unforced compile (no web, spilled by SpillObvious, or
  cut before its pop: `first` / `last` reach every web of the name); the two are in different classes (each class
  has its own list); or they are never in the list together (OTHER pops in a pass before the split round that costed
  VAR, or the reverse);
- `REFUSED (set, but c2's own step overrides the order)`: the prio was set and c2 put the web elsewhere: a benefit <=
  0 (the pop sends it to SpillOrDefer whatever its place: `unspill` gives it a benefit), BetterToDefer's re-queue
  (min(component prio) - 1), a RestrictToReg pin to the head, or no pop at all (SpillObvious spilled a web of fewer
  than 2 references);
- `not reached`: no web of that name went through SpillObvious (reason from the unforced `regs`, as for `spill`).

**Derive (kind `prio`, in the default under the prio guard below, right after `reg`).** For each derived reg line `reg FUNC V REG` whose web got
another register unforced and whose REG an earlier colouring took (holder: the colouring that listed V as a
neighbour and got REG, as for an `interferes` refusal), the candidate is `prio FUNC V before:C`, C that holder (the
`need 'V>C'` question of rasim). Each is tried **in place of its reg line**, one forced compile on top of every other
line, at most 6, and kept when the prio line applies and the code is no further from the original (bdiff, then
rdiff); a derived reg line the new order makes c2's own choice is then left out (`(now c2's own choice, left out:
...)`). The candidates not kept go through the pair stage (`--pairs`); the replaced reg lines stay derived lines, so
the reg kind's pair trials can still bring one back. No candidate when REG was free when V popped (ChoosePhysReg's
weights chose, not the order).

**Splits: covered by `prio`, `reg` and `spill`, no directive of their own [C code; I where stated].** Every way a web
is cut before or at its pop follows from state the three directives already set: (1) OrderGlobregs splits a web whose
avail set is empty when the class starts (a call's kill set: no register exists for it; InsertAdditionalSplitsOne
puts the cuts where a register becomes free); (2) UpdateAffectedGlobregs splits a neighbour whose last register a
colouring took, and HandleCurrUncolorable a web popped with nothing left: both are functions of which webs were
coloured before it and with what (pop order and registers); (3) SpillOrDefer cuts a deferred web with enterloads
into one-block pieces (benefit: `spill` / `unspill`); (4) InsertSplitPoints cuts the uncoloured webs live where the
coloured values plus an instruction's temporaries reach `_MaxPhysRegs` (K): which webs are coloured there is the pop
order. The pieces then come from deterministic rules (the maximal stretches over which one register is free;
NewLiveRanges' connected parts; regalloc.md 3.6.5, 3.6.11). Evidence: in the probes the split goes with the order,
not with a separate choice (prio.c's `sp` on 15.00: `n`, cut by InsertSplitPoints in passes 1 and 2 and coloured as
a pass-3 piece unforced, popped `first` is coloured whole in pass 1; x87color.c `rowk`, `fpreg r st`: r, cut while
the coefficients' pieces were coloured, stays whole). What is not covered: InsertSplitPoints' cut of a web that still has a register free (the
point (4) when the count reaches K is c2's heuristic: keeping the web whole would leave it to be split later only if
no register is left, HandleCurrUncolorable's path), CmdReduceSplits' pruning of that set (class 0; its rule is read
only in outline, regalloc.md section 9), and InitialSplitPoints (not read). Forcing "no split here" would mean taking
a web out of InsertSplitPoints' returned set and out of the split points' own sets before UpdateAffectedGlobregs; not
built: no real row has needed it yet (the measured rows below all differ in registers that pop order and register
lines explain), and the split point sets' layout per build is not read. **[I]**

**Probes** (tests/data/c2force/prio.c, prio_reach.c, priodrv.c; tests/probes/c2force_prio.py, 8 checks, identical on
13.10.3052, 13.10.3077, 14.00 and 15.00 except where said):

- **The reached state.** prio.c's f: v and w live across calls; w (5 references) pops first and takes esi, v edi.
  `prio v before:w` applied (pop 2 -> 1, edi -> esi). prio_reach.c is the same function with v's four uses written
  in both arms of the `if`: v's priority rises above w's (the arms' pressure counts v), stock c2 pops v first, and
  the late flow optimiser merges the two identical tails again, so its instructions are f's: **the forced f is
  prio_reach.c's stock code, bdiff 0, 38 instructions on every build** (against the unforced f: bdiff 33). So this
  forced order is one a source reaches, with the same bytes. Run equal (priodrv.c, 88 lines).
- `w after:v` gives the same code; `v first` applied; `w before:v` the unforced order (applied, c2's own);
  `v before:zz` refused (no pop to compare); `zz first` not reached; `--directives` with `v#1 before:w` applied and
  `w#2 last` not reached (one web).
- XMM (`/arch:SSE2`, class 6): fx's `local8 before:local10` applied (xmm1 -> xmm0); `o before:local8` refused (o is
  int: another class's list); `param7 first` (pop 5 -> 1, xmm4 -> xmm0) and `local10 last`; runs equal.
- `sp`: `prio n first`: n coloured whole in pass 1 (15.00: unforced, cut before its pop, coloured in pass 3; the
  other builds colour it whole either way).
- Derive: the forced f as the original: regmap derives `reg v esi` and `reg w edi`; the prio search puts `prio v
  before:w` in place of v's line and leaves w's out as c2's own choice: one pop order, bdiff 0; the default derive
  (every kind) ends MATCH with it.

**Real rows (before / after this kind, read-only; 2026-12-03).**

- Spore (cl 15.00), the STUCK rows of the c2force-miss mining with `register` left and a forced bdiff of 120 or less,
  22 of 59 measured (each row two full derives: every default kind without `prio`, then the default with it; sources
  from the project's working branch). The prio search found candidates in 10 and kept lines in 7; every one of the 22 also
  has `icount` left (an instruction count apart), so none reaches 0. Aligned (bdiff, rdiff) without -> with prio:
  00b146a0 (103, 81) -> (103, 78), 5 reg lines -> 3 prio lines; 00f374f0 (64, 24) -> (61, 24); 00a57da0, 00a57f20,
  01041d50, 00a01a00 unchanged with fewer reg lines (6 -> 5 + 1 prio, 1 -> 1 prio, 2 -> 1 prio); **00d9d420 (110, 84)
  -> (116, 85), worse**: the prio search itself improved its stage (129 -> 121) but the later kinds and the leave-out
  trials ended elsewhere than without it (without prio the reg pair stage found `pa ebx`, 119 -> 110). The other 12
  rows: no change (no derived reg line, or none a pop order explains).
- Mount & Blade (cl 13.10.3052), the 21 c2force-equivalent rows (match/c2force/forced.txt), `--derive reg` against
  `--derive reg,prio` from their sources and the originals (read-only): 15 derive no reg line (their files force
  scratch, order, slot or x87 choices), 4 are not eligible (shape), 0x46bc70 MATCH with one reg line (no candidate).
  0x4c25e0 (19, 1) both: four reg lines -> `prio t482 before:a#2` and one reg line; 0x41a6b0 (38, 1): a candidate
  (`_Newvec#1 before:t275`), not kept.

So on these rows the pop order replaces register lines (one prio line standing for two or more registers) more often
than it improves the score: the register differences they keep are mostly not pop-order differences.

**The prio guard (2026-12-03; prio back in the default derive).** A prio line is kept at its own stage when the
code is no further from the original, but the kinds after it then start from another place, and the run can end
worse than without it (00d9d420 above). So a derive with prio that keeps a prio line and ends short of bdiff 0 is
made again without the prio kind (its report in KEEP/prio-guard/noprio.txt, its keep dir KEEP/noprio), and the
closer end (bdiff, then rdiff; a tie keeps the prio run) is the result: its report, its `--write-directives` file,
its `--json` record with `prio_guard` {prio_lines, twin: {bdiff, rdiff, verdict, exit}, kept: prio | noprio}, and its
forced compile in KEEP/forced (the prio run's moved to KEEP/forced.prio). While the second run goes on, `--json` already holds the prio run's record (`prio_guard.twin` "running"), so a run killed by an outside time limit still leaves its result (M&B F35: 14 rows killed at 20 minutes after their first verdict). A run that keeps no prio line, or ends at
bdiff 0, is not made twice. C2FORCE_PRIO_GUARD=0 turns it off. Spore 00d9d420 (cl 15.00, the source as of
2026-12-03): without the guard 116 / 85 with 5 prio lines; with it the no-prio run's 110 / 84 is the result (the
second run 42 s on top of 65). The first real win of the kind: M&B decode_utf8 0x487b00, closed by one `prio cnt
before:out_len` line (F34, 2026-12-03).

## Slots (milestone 2): `slot FUNC VAR OFF`

`--force slot:VAR=OFF` or a file line `slot FUNC VAR OFF` moves frame element VAR to offset OFF after the stack packer
has placed every element. VAR is the listing's name (`_x$802`, `$T815`, `tv12`), a stem (`x`, `_x`, `_x$`: the scope
number left out; ambiguous stems are refused) or `@IDX` (the element number, SYM+0x3c). OFF is in the listing's
`name$ = N` coordinates, the `offset` column of `c2trace.py slots`. The frame size and every other slot stay as
the packer made them: a move only re-uses bytes the frame already has.

**Where, per build, and why [C].** ColorStackElements' exit, after the offset loop and (14.00, 15.00)
`FixOffsetsForEbpAdj`, so the offsets read and written are the final ones (13.10 applies the EBP adjustment inside
the loop). Nothing reads an element's offset before this point; every later reader (the encoder, `StkGetOverlayedSyms`,
`ItfSymsPartialInterf`'s offset compare after `_PostStackPack`) sees the forced one. Table key `force.slot`
(14.00: `FORCE14["slot"]` in c2trace.py):

| build | `at` | displaced | globals (elements, num2sym, LiveOnDef, colours, count, FUNC, overlays) |
|---|---|---|---|
| 14.00 | 10beb703 | `pop edi; pop esi; pop ebp; pop ebx; add esp,0x2c` | 10d0faac 10d0faa4 10d0faa0 10d0fa9c 10d0fa98 10d0d700 10d0dd38 |
| 15.00 | 5113a0dc | `pop edi; pop esi; pop ebx; mov esp,ebp; pop ebp` | 51255af8 51255af0 51255aec 51255ae8 51255ae4 51253cf4 51254334 |
| 13.10.3077 | 10790f31 | `pop edi; pop esi; pop ebp; pop ebx; add esp,0x28` | 108a78a0 108a7898 108a7894 108a7890 108a788c 108a9128 108ac144 |
| 13.10.3052 | 1079d5c5 | the same bytes | 3077's minus 4; overlays 108ac140 |

An element's offset is SYM+0x28 for a temp (kind 3), SSR+0x18 for an auto or a parameter (frame.md 4.8). FUNC
fields: alignment cap +0x48 (13.10 +0x3c), flags +0xac / 15.00 +0xb0 / 13.10 +0x8c (alloca 0x100, 13.10 0x80; GS
copies 1), no-home byte +0x52 (13.10 +0x46), cookie SSR +0x5c (13.10 +0x50), read off the packer's own tests
(14.00 10beb14b..10beb16a, 15.00 51139ad4..51139b71, 3077 10790d16). `c2force.py --hookchk` checks each `at` (whole
instructions, `ret 8` within 8 instructions, no branch into the displaced bytes; a byte pattern inside another
instruction of the same function is not counted).

**Legality, checked in this order [C].** The directives of one function are a target layout and are checked as a
whole: each move passes its own tests, then every candidate is checked against every other element at its *final*
offset (the other candidates moved), failures are dropped and the rest re-checked until none fails. So two live
elements can swap slots.

| reason | check | why |
|---|---|---|
| `missing` / `ambiguous` / `duplicate` | no element of that name (the refusal lists them) / several / a second directive for it | |
| `param` | VAR is a parameter (kind 5) | its home is the calling convention's |
| `gs` | any colour has a GS level (+0x18) | /GS buffers must stay next to the cookie; not checked, so refused |
| `layout` | VAR's own range is in no overlay as read | wrong offsets for a build: nothing is forced |
| `align` | OFF % min(1 << (SYM+0x2c − 1), FUNC cap or 4) | the packer's own alignment for the element (frame.md 4.6) |
| `noslot` | no colour slot (overlay range) holds [OFF, OFF+size) | the frame would have to grow, or the range straddles two slots |
| `param-home` | the range meets a parameter's home and FUNC has a cookie, GS copies, alloca or the no-home bit | the cases where the packer offers no homes (frame.md 4.5) |
| `shared` | another auto with the same SSR overlaps | the two are one storage record |
| `overlap` | an element X whose final range meets OFF's: X ∈ LiveOnDef[VAR] or VAR ∈ LiveOnDef[X], or either never shares (SYM.fl6 & 4) | c2's own conflict test (frame.md 4.3), read from the full LiveOnDef sets (not the trace's 12 nodes) |

**Keeping the rest of c2 right.** Two passes after packing ask "which symbols share a slot": the scheduler's DAG and
the alias test go through `StkGetOverlayedSyms` (the overlay list, one per colour: offset, size, member list) for
address-taken symbols, and `ItfSymsPartialInterf` compares frame offsets for direct stack symbols [C 14.00
10b1c0c5, 10b72534]. So an applied move also takes VAR out of its old overlay's list and appends it to the list of
the slot it moves into (at the tail: `StkUpdateOverlayOffsets` re-reads an overlay's offset from its first member);
an overlay none of whose members still sits in it gets size 0, so it can never be returned for another symbol. On
13.10 the lists hold only address-taken members (3077 10790ec7), and the same rule is followed.

Log lines: `# c2force N applied FUNC NAME elem E size S OLD -> NEW slot BASE SIZE`, `... same ...`, `... refused
FUNC NAME elem E size S OLD want NEW: why`.

## Colours: `corder FUNC A < B [< ..]`, `cwidth FUNC VAR N`

A slot move only re-uses bytes of one colour; what M&B 0x4caa40 and 0x4b9110 need is a different layout of whole
colours (frame.md 4.6 to 4.8): 0x4caa40's 11 slot lines were refused `overlap` / `noslot` because the `i` colour
(key 5000) sorts below sel / a (3250) and the flags (3000..4000) in ours and not in the original; 0x4b9110's char `c`
is a 1-byte colour, which 13.10's allotemp leaves unaligned (+3 in its dword), where the original's (a compiler
temporary: the original passes the char to an inline helper) is aligned (+0), sorting first all the same.

- `corder FUNC A < B [< C ..]` (`--force corder:A<B<C`): the colours holding A, B, C (elements named as for `slot`:
  listing name, stem or `@IDX`) take the positions those colours already occupy, in the chain's **address order**
  (A's slot below B's, in either frame kind); every other colour keeps its place.
- `cwidth FUNC VAR N` (`--force cwidth:VAR=N`): VAR's colour gets allotemp alignment N: its slot is aligned to N and
  its size rounded up to a multiple of N, as allotemp does for a colour one of whose members has alignment N. The
  colour's size (+8) and so its sort key stay; on 13.10 this is the only way a 1-byte colour gets an aligned slot.

**Where, per build, and why [C].** In ColorStackElements, after the colours are in their final order (QSortColors ran
when T > 128 or with /GS, `TryEbpAdjust` chose its adjustment) and before the offset loop reads the first colour: the
loop allocates each colour with `allotemp(colour.size +8, colour.align +0x14)`, gives its members (+0, an SBV of
element numbers) the base, and builds the overlay list (StkGetOverlayedSyms) from the colours in that order, so
nothing has read a colour's place yet; a permutation of whole 0x1c-byte colour records and a wider +0x14 are seen by
every later reader as if the sort and the colouring had made them. Table key `force.slot` (`colour`, `nparams`, the
parameter-colour count, `step`, where the loop's step is: +1 an EBP frame, colour 0 nearest ebp; -1 an ESP frame,
colour 0 nearest esp):

| build | `colour` | displaced | step | nparams |
|---|---|---|---|---|
| 13.10.3052 | 1079d48d | `mov dword [overlays 108ac140], 0` (10 bytes; the join after the sort is 1079d487, c2slots' "after the sort" probe) | ecx | 108a7898 |
| 13.10.3077 | 10790df9 | `mov dword [overlays 108ac144], 0` | ecx | 108a789c |
| 14.00 | 10beb38d | `cmp esi, ecx; mov [overlays 10d0dd38], ecx` (the join of both step paths) | [esp+0x2c] | 10d0faa8 |
| 15.00 | 51139d81 | `cmp esi, ecx; mov [overlays 51254334], ecx` | [ebp-0x20] | 51255af4 |

Probes (`tests/data/c2force/colours.c` + `colourdrv.c`, 7 checks in tests/probes/c2force.py; the probe file 28 / 28
on 13.10.3052, 13.10.3077, 15.00 and 14.00): `three` (three live int colours) `a < c < b` applied, a and b trade
places (-4 / -12), c stays, and with `/Oy-` (an EBP frame) `b < c < a` applied in address order; `zz` missing, the
parameter `n` refused param; `twoin` x and y one colour: same; `onechar` the char's 1-byte colour `cwidth 4`
applied (-5 -> -8), `i` 2 narrower, 8 align, `ch` 3 bad; `gsbuf /GS` both refused gs; derive: the forced `three` and
`onechar` as "the original" give `corder _a$ < _c$ < _b$` / `cwidth _ch$ 4` and bdiff 0; run-time equality: `three`
and `onechar` forced, linked with colourdrv.c and run under wine, print what the unforced ones print.

`--hookchk` checks each: >= 5 bytes of whole instructions, the overlay-list store within 2 instructions, no branch
into the displaced bytes. The point needs the `fslot` globals (colour table, count, elements, FUNC), so it is set up
with the slot point (`# c2force colourpoint N` in the log). x64 (17.00 StackPack): "x64 colours" below.

**Legality, checked in this order [C].** A corder or cwidth only chooses among layouts c2 itself makes: the colour
order is the sort's (or the creation order) for some uses and sizes, allotemp places any order of colours without
overlap (each colour gets its own bytes, members of one colour were made conflict-free by colorElemental), and a wider
alignment is always valid. The frame size can change by the padding allotemp adds, which the forced listing shows.

| reason | check |
|---|---|
| `missing` / `ambiguous` | no element of that name / several (give `@IDX`) |
| `nocolour` | no colour lists the element (it was not packed) |
| `param` | the element's colour is a parameter's (index < the parameter-colour count): its home is fixed |
| `same` | corder: two names are in one colour (a colour is one slot; that is a `slot` question) |
| `gs` | a colour has a GS level (+0x18): /GS buffers must stay next to the cookie in their sorted order; not checked, so refused |
| `bad` / `narrower` / `align` | cwidth: N not a power of two / below the colour's own alignment (its members need it) / above the function's alignment cap (FUNC+cap or 4), which allotemp would cut it to |

Log lines: `# c2force N applied FUNC corder A c2->c0 B c0->c2 (esp frame)` (each colour's index before and after),
`... same ...`, `... refused FUNC corder: why`; `# c2force N applied FUNC cwidth VAR colour C size S align A -> N`.
Directive lines come after the order lines in the file the DLL reads (their index in the report).

**Derive (kind `colour`, part of the default `--derive`).** From the original's offset per element (the slot
derive's map, both readings): a local colour's original base is its members' (the majority of the well-voted ones,
each member's place in the colour taken as ours). `cwidth N` where our base is the original's plus 1..N-1, the
original's is N-aligned and the colour is smaller than N; then `corder` for the colours whose address order differs
(the chain without the ends already in place; colours whose members disagree, or that share an original base, are
left out). With colour lines derived, the slots are traced again on the colour-forced compile and the slot lines
derived from that one. M&B (13.10.3052): 0x4b9110 `cwidth _c$76324 4` (colour 5, one byte at -3277, the original's at
-3280): every element at the original's offset, forced bdiff 2 -> 0; 0x4caa40 `corder _po$ < _pk$ < _twice$ < _ek$ <
_eo$ < _sel$ < _count$ < tv2932` (eight colours by the original's offsets): unforced bdiff 41, forced 18 (37 before
with its 11 refused slot lines); five 1-byte elements are still 2 bytes off, refused `noslot` as slot lines: the
original has 2 bytes between eo and sel and one below po that no aligned instruction names [I: an element or padding
ours does not have].

## Scratch picks: `scratch FUNC tN[#k] REG [keep]`

M1 left registers outside Color unforced; five of the ten Spore `regalloc` rows differ only in scratch picks
(RegAssign, regalloc.md section 6), so this knob forces them. `--force scratch:tN=REG` (`tN#k`: the temp's k-th pick;
`:keep` for `keep`). tN is the temp as RegAssign sees it (SYM+0x1c: `c2trace.py scratch --export`'s `tmp`; the IL
text of the pick can name another temp, "[temp t69 in the final code]").

**Where and how [C].** RegAssign's preference test, after the preference is derived and before the cursor is read
(14.00 10bda895 `mov eax,[ebp+0x30]`, 15.00 51128987 `[edi+0x30]`, 3077 10775b1a and 3052 10794e8a `[edx+0x30]`).
The DLL makes REG the temp's preferred register (SYM+0x30 = &_RegSym[REG]) only when RegAssign's own preference test
will take it, so RegAssign itself makes the pick: REG is not esp and in regAvail (`reserved`), `_RegMap[REG]` is
free (`busy`, naming the holder), not esi / edi / ebp for a byte temp (`byte`), the temp is not in
`_BvConflicts[REG]` (`conflict`: REG is defined bare, clobbered by a call, or holds a value whose last use comes
while the temp lives, regalloc.md 6.2), and the temp is an integer one (`class`). A preference pick does not move
the cursor; unless `keep`, a forced eax / ecx / edx also sets `_NextIntPos` to the entry after REG, which is what a
rotation pick of REG leaves, so the later rotation picks run in the phase the original has. Table key
`force.scratch` (tmp / leaf locations, _RegMap, regAvail, _BvConflicts, _RegSym, _NextIntPos, _IntPhysRegs).

## Riscify (cl 13.10): `riscify FUNC K REG|none` (2026-12-03)

```sh
# the register Riscify gives the load it splits off `p[i] |= b` (GetReg call 5), or no split; check the program
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/riscify.c --func rsp --force riscify:5=ebx \
    --run tests/data/c2force/riscifydrv.c
uv run tools/c2trace.py scratch tests/data/c2force/riscify.c --func rsp --c2 13.10.3052   # the R rows: calls 1..7
```

**What Riscify decides that nothing else forced [C, regalloc.md 6.6].** 13.10 runs Riscify after RegSimpleAssign
(14.00 and 15.00 have no such pass). For every instruction whose opcode has `_Opcode_dope & 0x400` (add, or, cmp,
push, test, ...; never mov, lea, imul) it asks GetReg for a register, walking each block from its last instruction
up; with an answer R it splits the first memory operand off into a load to a new temp (`add eax, [m]` -> `mov R, [m];
add eax, R`; a memory destination becomes load, op, store). Two of its outputs are choices: **which register** (GetReg
rotates over `_IntPhysRegs` from a cursor that every successful call moves and every block resets, skipping the busy
set: a heuristic, the same kind as RegAssign's rotation) and **whether to split** (only GetReg finding nothing stops
it). What happens to a split later is c2's own: RiscifyEarlyUndo puts 16-bit splits back, Riscify_undo (PreEncode)
every split whose load is still next to its use; those are consequences, not choices (`c2trace.py scratch` says per
R row which one happened). Before this kind, a Riscify temp's register was a regs `?` / scratch `R` row c2force could
only explain (`rasim scratch want:`), not force.

**Where [C].** GetReg's entry and return: 3052 `@GetReg@8` 10786b9d, 3077 10785179 (`force.riscify`: getreg,
cursor, list, count; the cursor 108b0228 / 108b022c, `_IntPhysRegs` 108a9734 / 108a9738, its count 108b022c /
108b0230). At the entry the DLL reads what the answer depends on: the busy set (arg 1: the set's first node, chunk 0,
a bit per register), the byte flag (arg 2) and the cursor; at the return (eax: c2's number, 0 none) it replaces the
answer and sets the cursor as GetReg itself would have (REG's entry; unchanged for `none`, as GetReg leaves it when it
finds nothing), so every later call in the walk follows the forced one. The DLL counts GetReg calls per function: K
is the K-th call, the R rows of `c2trace.py scratch` (a function's EH funclets, if Riscify walks them, count too).
`--hookchk` checks that the point is `@GetReg@8`'s entry and that GetReg reads the count, writes the cursor
(`mov [cursor], esi`), indexes the list and ends `ret 8`. The hook is installed only for a directive file with a
riscify line (a traced GetReg, scratch's origin event, gets the force before its log).

**Directives and legality.** `--force riscify:K=REG|none` or `riscify FUNC K REG|none`:

| reason | check | why |
|---|---|---|
| `reserved` | REG not in `_IntPhysRegs` (as GetReg reads it) | ebx / ebp zeroed there when the function cannot use them; esp never listed |
| `busy` | REG in the call's busy set | live there: GetReg itself skips it in every pass |
| `byte` | a byte value and REG not eax, ecx, edx or ebx | GetReg's own byte test |
| `reset` | the cursor is at its block reset at the call (the block's first call, or no earlier call in the walk found anything) and GetReg found a register | from the reset GetReg's answer is fixed (the first free entry in pass order); another register needs a cursor some earlier call left, and none did |

Otherwise REG is a register GetReg returns for some cursor position (the first free entry after it), and the cursor
there is the product of the calls before it in the walk (the instructions after it in the block): the same standing as
a forced `scratch` pick. `none` is always correct code (the instruction keeps its memory operand, as when no register
is free) but stock c2 reaches it only when every listed register is busy. Log: `# c2force N applied|same|refused FUNC
riscify call K busy B byte Y cursor C got R0 -> R` (`want R: why` when refused). Report: `applied (busy ...): edx ->
ebx; the cursor moves to ebx's entry`, `applied ... already` (c2's own), `REFUSED (...)`, `not reached` (no call K:
/O2 or /Ot only, `_PogoFlag != 1`).

**Derive (kind `riscify`, opt-in (`--derive ...,riscify`; M&B F34: no row closed by it), 13.10 only, after `scratch`).** A scratch trace with the origin events
(c2scratch.riscify_calls) on the compile with every earlier line forced; for each call whose split the final code
keeps (temps made, a listing offset), the original's register at the aligned instruction (c2scratch.orig_regs, the
scratch derive's alignment); each call whose register differs is tried as `riscify FUNC K REG` on top of the kept
lines, one forced compile each, at most 6, kept when the code comes closer (bdiff, then rdiff) and the line applies;
then the pair stage (a later call's answer depends on the cursor an earlier one in the walk leaves).

**Probes** (tests/data/c2force/riscify.c, riscifydrv.c; tests/probes/c2force_riscify.py, 4 checks, 13.10.3052 and
13.10.3077; skipped on 14.00 / 15.00): rsp's calls 5 (`p[i] |= b`, edx) -> ebx and 2 (`q[2]`'s load, edx) -> esi
applied (both splits kept, the cursor moved with them), run equal; call 5 `none` applied (not split: 22 -> 20
instructions), call 1 `esi` refused `reset`, call 7 `esi` refused `busy`, call 40 not reached, run equal; the derive
finds both lines against the forced rsp as the original (bdiff 0); `--hookchk` ok on both builds.

## The two-address destination: `dest FUNC K 1|2` (cl 13.10.3052 only, experimental, 2026-12-23)

```sh
# which source a commutative two-address instruction overwrites: list them, then force one and check the program
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/dest.c --func ds_dies --force dest:list
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/dest.c --func ds_dies --force dest:0:2 \
    --run tests/data/c2force/destdrv.c
```

**The choice [C].** `base += f()` with `base` dead afterwards is `add eax, esi` (the call's result overwritten) or
`add esi, eax` (the variable overwritten). LoOkInstr (src/c2/lower.c, read on 14.00; 13.10.3052 behaves the same)
decides it for a commutative instruction whose result is a single-definition temp, as the action word LoLegalizeTuple
acts on:

| the sources | action word | what LoLegalizeTuple does |
|---|---|---|
| the first is a single-definition temp | 0x20 | ties the result to it (LoLinkRegs): it is overwritten |
| only the second is one | 0xa0 | swaps the sources, then the same |
| neither is | 4 | `mov tN, src1` in front, and ties the result to tN |

So an expression temp is always overwritten before a variable is, whatever the IL's operand order: that is why `swap`
(the operand sort) does not move this. If the original overwrites the variable, its compile had another form there:
probably the assignment to the variable survived (`base = base + t`, then the use of `base`), where ours was
copy-propagated into the use **[I]**.

**The directive.** K numbers FUNC's candidates over the whole compile (a commutative two-address integer instruction of
at most 4 bytes, two register sources, a single-definition temp as result; `dest:list` prints them, and so does a K
that is not reached); 1 or 2 is the source, in the order printed, that becomes the destination. The DLL writes the
action word LoOkInstr gives that source in that role: 0x20 for a single-definition temp, 4 (a copy) for a variable, with
0x80 (swap) for the second. c2's own code then swaps, copies and ties, so the value computed cannot change, also when
the variable is read later (tests/data/c2force/dest.c, `ds_live`: one `mov` more, the program prints the same). Where
the variable dies, Color usually gives the copy the variable's register and the `mov` disappears. Refused: an action
word with anything else in it. The hook is LoLegalizeTuple's read of the word, 10772816 (`force.dest`: tuple edi, word
[esp+0x18], opcode flags 10868a80; `--hookchk` checks the instructions); it is installed only for a file with a `dest`
line. No other build has the point yet.

**What it closes.** Two Mount & Blade rows, both from bdiff 4 to bdiff 0 against the original's listing: 0x4b6070
(`xor esi, eax`) with one `dest` line, 0x524420 (`add ebp, eax`) with a `dest` and a `prio` line (the copy adds
references to `base`, so its priority rises from 24 to 40 and it pops before the neighbour that should get ebx;
`prio base 24` puts it back). Both files are what the derive writes from the original's listing alone.

**Derive (kind `dest`, in the default set on 13.10.3052; not mentioned on the other builds).** It runs after `inline` and
before every other kind. The candidates are the instructions `dest:list` prints whose opcode our listing has as `op reg,
reg` where the code differs from the original's, those on the same source line first, at most 12. Each is tried with its
other source overwritten and kept when (rdiff, bdiff) falls: register-blind first, because the registers are derived
later (0x524420: the `dest` line alone moves bdiff 4 -> 12, rdiff 2 -> 0). For a kept line that made a copy of a variable
with one web, `prio VAR N` with N its priority without the copy is tried too, and kept when bdiff falls. If that gives
the original's code, no other kind is derived. Otherwise the `dest` lines, derived or given, go to every later compile, as the
inline lines do, so the temps the other kinds name are those of the compile with them. `dest` is not derived on top of
given lines of other kinds (they are named without it), and `--minimize` keeps the `dest` lines (each was kept for lowering
the score).

**The first version was wrong [C].** Until 2026-12-23 the kind (commit 201e2fd5) changed the leaf LoLinkTmpregs ties,
at 107548a4. That is after the swap and the copy were decided: the instruction still overwrote its first source, while
the result was tied to another one, so c2 stored the wrong register without a message (of the 8 forced compiles of
dest.c, 4 printed other results and 2 stopped with C1001). It made 0x524420 12 and 0x4b6070 14 (its K 12) from the
original, for the same reason. Its K also counted other instructions: a `dest` line written for it does not carry over.

**Probes** (tests/data/c2force/dest.c, destdrv.c; tests/probes/c2force_dest.py, 5 checks, 13.10.3052): every forced
program prints what the unforced one prints.

## Schedule (milestone 4): `order FUNC R L1 < L2 [< ...]`

`--force order:R:L1<L2<L3` or a file line `order FUNC R L1 < L2 < L3`: in scheduling region R of FUNC the DAG nodes of
lexical index L1, L2, L3 issue in that order wherever the dependence graph allows. Names: R is c2sched.py's region
number (the R-th `SchSchedGraph` call of the function, 0-based; the DLL counts the same calls), L the node's `lex`
(DAGNODE +0x3a, 13.10 +0x36): both deterministic for one source and compiler, both printed by `c2sched.py` and
`schedwant.py`. They are not stable across source edits; `--asm-vs` derives them afresh from the original's listing
on every run (below), which is the stable form: what is checked in is the source plus the original.

**Where, per build, and why [C].** In `SchSelectInstrs`, the point where the walk of the ready list has chosen node
B (edi) — its unit, busy and earliest-cycle tests passed — just before B is unlinked from the ready list and
issued (14.00 10c72378, 15.00 511da323, 3077 107b520c, 3052 107886ce). A second point in `SchSchedGraph`, after the
region's entry / exit nodes are stored (14.00 10c720f6, 15.00 511da06c, 3077 107b5357, 3052 1078893e), counts regions.
If a chain through B has an earlier node X that is not issued (DAGNODE flags & 0x10) and is in the ready list
(every predecessor issued, or only breakable ones left: c2's own notion of ready), the DLL replaces edi with X (the
earliest such X): the unlink, the issue bookkeeping, `SchmdBreakDep` for its breakable predecessors and the
successors' readiness then run for X exactly as for any pick. B stays ready. Table key `force.sched` (pick, region,
ready head, entry, exit, lex / unit / flags offsets).

**Legality [C].** Correctness is the DAG's: a node is only ever issued when ready, so every true, anti, output,
memory, volatile and control edge holds; a pair the DAG orders the other way can never be forced and is reported
`not-ready` with the unissued predecessors it waits on (`schedwant.py --dagdiff` lists every edge of the region
that blocks the original's order, memory edges first: sched.md "The DAG diff"). x87 nodes (unit 2) are forced with
c2's two x87 rules re-checked ("x87" below, T35 M3c): refused `x87-order` (an x87 X with an unissued x87 node of
lower lex: c2 issues x87 instructions in IL order) and `fpsch` (SchmdBadForFPSch, c2's own call, says an integer X
must wait after an fxch). Refused also: `missing` (no node of that lex in the region), `passed` (X was ready but
another chain's forced pick or a refusal issued first). Every issue in a
region with directives is logged (`# c2force pick FUNC R lex`), and c2force reports per chain how many pairs hold
in the order that came out: applied, PARTLY (with each refused pair and why) or REFUSED.

### `hold FUNC R L1 < L2 [< ...]`: an order chain that holds a node back (M&B papercut 7, 2026-11-30)

`order` only promotes: when c2 picks B and the chain's earlier X is not ready, B issues and the pair is refused. A
`hold` line (`--force hold:R:L1<L2`) is the same chain, and in that case B waits: the DLL issues another ready node C
instead, the first one after B in the ready list (c2's priority order; then from the head) that is not the region's
exit, not itself held by a hold chain, and passes the two x87 rules above (`x87-order` for an x87 C, `fpsch` for an
integer one). C is ready, so every DAG edge still holds; c2 picks again, and once X's predecessors have issued X is
promoted as for `order`. The report adds `N hold(s): B for X (issued C)`. Before holding, the DLL walks X's unissued
predecessors: when X waits on B itself through the DAG (a real edge: the pair can never hold) nothing is held and
the pair is refused `not-ready` exactly as `order` refuses it, with no other node moved
(`# c2force N hold FUNC r R lex B for X: it waits on this node through the DAG`). The derive tries hold for the
chains it had to close over our DAG when the closed chains made the code worse (`# order chain(s) ... as hold`), and
for every derived chain with a pair refused not-ready in its checks (section "The derive's written set" below).
Builds: every x86 build with the schedule point (13.10.3052, 13.10.3077, 14.00, 15.00), x87 nodes included. Hold
lines share the order table (512 lines, 96 nodes a chain); a line past a limit is reported `bad` with the limit, never
cut. Probe: sched.c `args`, `order 5<6` refused not-ready (5, the push of p[1], waits on the push 3), `hold 5<6` applied
with one hold (6 for 5, issued 3: `1 2 4 3 5 6 ..`), run equal; `hold 5<4` (5 reads the register 4 loads) refused
not-ready with nothing held.

**Why it helps no Mount & Blade row (the earlier prototype's result, re-measured).** A hold only adds what a chain
closed over the DAG predecessors already gives (the derive's closure puts X's predecessors before B; a hold lets c2
place them): both reach a pair whose X waits on an unissued predecessor that does not depend on B. Every `not-ready`
refusal left in the M&B rows (cl 13.10.3052, today's sources, every kind derived) is the other case, a DAG edge from
B to X, which no issue order can cross; the dagdiff of each names it:

| row | region, pair | the blocking edge (dagdiff) | what it is |
|---|---|---|---|
| 0x479980 | r9 `26<25` | `cut:25>26 mem-true`: `mov [o.w], ecx` (s616) -> `mov edx, [f]` | a store to the address-taken local `o` before a load through `f`: the original's source had no alias between them (cutting it gives the original's order) |
| 0x479e20 | r7 | `cut:15>16 mem-true`, `cut:15>17` | the `hi.y` store before the load of `r->shape` (same kind) |
| 0x4b7460 | r15 `17<16` | `cut:16>17 mem-true`: `mov [esi+0x599c], eax` -> `mov ecx, [esi+0x968]` | one base register, disjoint offsets, still an edge: the store's address was not `this + const` when the interference was built (sched.md rule 4a) |
| 0x4b7460 | r28 `4<3` | `cut:3>4 true+control`: the `cmp` before its `jcc` | a mislocated chain: the original's compare form differs (`cmp ebp,1; cmp ebp,2`), not an order |
| 0x492530 | r4 `4<2` | `cut:2>4 control`: the `_shift` store before the region's branch | the original has the store in the other block: cross-block placement ("Flow" below) |
| 0x4832b0 | r21 `23<13` | `cut:13..18>20 mem-true+mem-output`: six constant stores before `call operator new` | a call is a barrier (sched.md rule 3): the original stores after the call, a different source order |
| 0x4556d0 | r44 `5<3` | `cut:3>4 true`: `mov ecx, [g_mission+0x5c]` -> the `cmp` that reads ecx | the original folds that load into the compare (load folding, the row's second residue): a mislocated chain |
| 0x43bdb0 | r5 | (applied since the closure, 4b5cd3e) | bdiff 2 left: the original's dead `fst [esp+0x3c]` |

Aligned bdiff with every kind derived (unforced -> forced; the same with hold, since no hold applies): 0x479980 4 ->
4, 0x4b7460 46 -> 42, 0x4832b0 60 -> 57, 0x492530 61 -> 31, 0x4556d0 13 -> 12. A hold line written for 0x479980's
chain reports `hold ... lex 25 for 26: it waits on this node through the DAG` and changes nothing.
So the M&B `g` rows need a DAG edge removed (an alias the original's source did not have: `schedwant` `unalias:X`
/ `cut:X>Y` name the source change), not a hold. A directive that cuts a memory edge would be an assumption about
aliasing rather than a choice c2 makes, so it is not provided.

## Deriving from the original (`--asm-vs`), in one run

With `--asm-vs ORIG.s` and no directives, c2force derives every kind (`--derive reg,slot,scratch,order`), each on a
compile that already has the earlier kinds forced: registers from regmap (as M1), slots from c2slots' alignment with
the original (`orig_map`: the original's offset per element, in our coordinates; split votes not used), scratch
picks from c2scratch (`orig_regs`: the original's register at each pick's aligned instruction), and issue orders from
schedwant (the original's order per region, placed through our listing; the chain is the wanted order without the
unchanged ends). It prints every derived directive (the file to keep beside the source) and scores the forced
listing against the original. Its output is line-buffered, so a run redirected to a file shows each phase as it
ends (an M&B derive takes 3 to 25 minutes). Where the time goes on a large unit: the swap derive (opsites' bundle,
first) traces every function of the unit, since the pass-2 operand sorts and the function's entry event are logged
before the DLL's function filter names the function; on M&B 0x4caa40 (poly_mesh_edge_face_ops.cpp) that compile
and its 100 MB log are 479 of 721 s, on 0x4daa10 514 of 631 s. A row without commutative-operand differences can
leave it out: `--derive reg,slot,colour,scratch,order,fpreg`. Repeated forced compiles of one directive set are
ccache hits (a second derive of a row takes seconds). Each search, and the leave-out checks, end with the pair trials
(`--pairs N`, section "Pair trials" below): two moves that only help together.

**Names the derive writes, and what its report says.**

- `reg VAR#k REG` when the regs report has more than one coloured web named VAR: one line per colouring k that has
  the register the original's code moves VAR from (the note says `2 webs named a coloured (edi ecx): the #2 with
  ecx`); `reg VAR REG` only for a name with one coloured web. Slot and colour lines use `@IDX` for an element whose
  listing name would also match another element (the DLL refuses an ambiguous name); scratch lines are `tN#k` for a
  temp picked more than once.
- A constant: regmap names a constant's register by value, `k0` / `k1` / `k-1` (section "Constants" below), the
  name the DLL also takes, so the line is `reg k0 REG` (`imm0` only where the value could not be read) and the
  forced compile reports c2's own verdict (M&B 0x4daa10: `REFUSED ... byte`, the zero is a byte web, stored through
  NodeA(char)'s f188). A value with no coloured web says why (`k0 has 5 web(s), none coloured (spill/defer)`), as a
  not-reached line does. A constant whose webs want different registers is a search (`# k0 web search`).
- `#   skip cwidth VAR N: not derived, N is above the function's alignment cap C`: the DLL would refuse it `align`
  (M&B 0x52b5c0 `_this$ 8`, 0x4b5c30 `_total$ 8`; the cap is FUNC's, 4 when it is 0).
- An order chain with a pair refused `not-ready` is followed by schedwant's `--dagdiff` of that region (from the
  derive's own sched compile, no extra compile): `DAG diff: N edges of ours, ..., K block it (memory: M)`, one
  `BLOCKS cut:X>Y` line per edge (memory edges first) with both nodes' text, and whether cutting them gives the
  original's order. The `cut:X>Y` names are schedwant's levers (sched.md "The DAG diff").
- `# pad/alignment difference at +0xOFF: ours N byte(s) of padding, the original none` (or the other way round, or
  two lengths) for each alignment pad (npad, `lea r, [r]`, `nop`) one side has before an instruction the other side
  has without it, from an alignment of both listings with the pads taken out. When the pads are the only difference
  left, `# oracle: the forced code is the original's but for the padding above`: a loop or label alignment
  (layout.md), which no directive changes. M&B 0x40dc50: `npad 1` at +0x2cf, before the loop's tail label, is the 1
  byte of its aligned 8.

**Derived kinds that make it worse are left out.** Before the forced compile, the derived directives are checked
against leaving each kind out, downstream first (order, scratch, slot, reg: leaving out a later kind never
invalidates the names an earlier one was derived with), one forced compile per kind, scored by bdiff then rdiff
(aligned measures: an inserted or moved instruction counts where it is, not against every later byte). A kind with
which the forced code is further from the original than without it is dropped, with a `# WARNING: the derived
<kind> directive(s) made the forced code worse (bdiff A rdiff B with them, C D without): dropped:` line naming each
line; a kept order or slot kind of 2 to 4 lines is then tried line by line the same way. Only derived lines are
tried (given ones stay). M&B 0x51ee80 (cl 13.10.3052, `--directives` with 4 scratch lines and `--derive
scratch,order`): the order chain `1 22 < 25 < 23 < 26 < 24` was derived through a mislocated lex (the original's load
folds into a `cmp` after scheduling, so the lex numbers do not line up) and took the forced code from bdiff 0 to 4;
it is now dropped with the warning and the result is bdiff 0 (the row's landed scratch-only file).

**A mislocated chain is closed over our DAG before it is dropped.** When a derived chain puts a node before a
predecessor it waits on in our DAG (an edge that holds it back, breakable ones aside; an x87 node also waits on every
x87 node of lower lex, the DLL's `x87-order` rule), that pair can only be refused `not-ready`. The derive prints
`#     not-ready in our DAG: lex A waits on B, C (after it in the chain); closed over them: order ...` and the
closed chain: the wanted order with each node preceded by the predecessors it waits on, pulled up (recursively) from
later in the order in the order's own sequence, then cut to the part that differs from ours as before. drop_worse
scores the closed chains first (one more forced compile) and keeps them unless they are worse (on a tie too: every
pair of a closed chain can hold), `# order chain(s) closed over the DAG predecessors they wait on (...)`; only then is
a chain that still makes the code worse dropped. The `not-ready` refusals of a forced compile name the unissued
predecessors the same way (`lex 16 waits on unissued lex 15`).

**Placing the original's order through our listing (schedwant.want_from_listing), three misplacements fixed.**
- Instructions whose text differs only by allocation and push depth (another register, an esp offset moved by a pop
  ours issues earlier) were matched by mnemonic in place: M&B 0x43f560's result stores and their stack loads, where a
  store took a load's place. Before the mnemonic steps they are now matched by shape: first the frame shape
  (`fshape`: registers masked, each esp offset read as a frame offset, offset minus the push depth `esp_depths` walks
  on each side, so `[esp+0x28]` after two pops is `[esp+0x30]` before them), then the shape with esp offsets masked
  (`oshape`), each in place, then nearby.
- A node with no code of its own (an x87 `OPPAREN`, a pseudo-op) has the offset of the next instruction. When another
  node at that offset is the instruction (its mnemonic), only that one is matched; the pseudo node keeps its slot, as
  an unmatched node does. Matched as well, it took a second original instruction of the same text: M&B 0x4dc350's
  OPPAREN 4 at the `fsub [real]` 5's offset matched the previous corner's fsub, so the chain began `5 < 1 < 2`;
  0x49ebd0's OPPAREN 9 at the `lea`'s offset came after the `fld` 11 that waits on it.
- An instruction the original issues more than 8 instructions away (`near`) from where the alignment puts ours is
  matched by its text when exactly one unused instruction of the region's stretch of the original has it (from
  `near` before its first match to at least the region's node count after it; a node with no anchor near it too). Unmatched,
  it kept its traced slot, which is early when ours issues it early: 0x4dc350's epilogue `pop edi` (`_epop` 17), ours
  at cycle 3 and the original's after the third corner store (13), was put before the OPPAREN 4.

M&B (cl 13.10.3052, every kind derived; aligned bdiff of the forced code, and M&B's `c2force_chk.py` on the written
file):

| VA | before: derived chain | bdiff | after: derived (closed) chain | bdiff | c2force_chk before / after |
|---|---|---|---|---|---|
| 0x49ebd0 | `31 < 11 < 4 < 6 < 10 < 9 < 12` (11<.. refused not-ready), `swap 192` | 7 | `31 < 9 < 11 < 4 < 12 < 10 < 6 < 13`, `swap 192` | **0** | FAIL / ok |
| 0x4dc350 | r1 `78 < 81 < 79`, r2 `5 < 1 < 2 < 6 < 3 < 17 < 4 < 7 < 8 < 9 < 10` (both PARTLY) | 4 | r2 `2 < 6 < 3 < 4 < 5 < 7 < .. < 13 < 17 < 14` | **0** | FAIL / ok |
| 0x4e85d0 | r4 `20 < 10 < 16 < 15 < 17` (16<15 not-ready: 16's OPPAREN 15) | 0 | r4 `15 < 10 < 16 < 17` | 0 | FAIL / ok |
| 0x43f560 | r2 `76 < 80 < 81 < 79`, r3 `6 < 7 < 10 < 13` (both PARTLY) | 24 | r3 `1 < 2 < 3 < 4 < 6 < 7 < 11 < 10 < 13 < 5 < 8 < .. < 19 < 18 < 20` | **0** | FAIL / ok |

0x43f560 ran with `--derive reg,slot,colour,scratch,order,fpreg,spill` (its swap derive reads nothing to swap and
its unit's trace takes 30 minutes); its derived scratch line is dropped as worse once the order holds (bdiff 18 with
it, 0 without). The derived chains are the hand-written ones of mountandblade-decomp's match/c2force but for the
place of an OPPAREN (no code) and nodes already in our order.

**`--write-directives` with a match keeps no line applied in part.** M&B's c2force_chk fails a row whose replay
reports any directive PARTLY, and a derive whose forced code matched with a chain PARTLY wrote that chain (0x4e85d0,
`20 < 10 < 16 < 15 < 17`, pair 16<15 not ready: `MATCH (1 applied, 1 partly)` and landed). Now (since 2026-11-30
with or without a match: section "The derive's written set" below; compared with the forced compile's code), each
PARTLY directive (an order chain with refused pairs, an fpreg or spill that held for
some pieces only) is tried, one forced compile each, in this order: left out; for a chain, cut at its refused pairs
(the runs of applied pairs, one line each); the chain without the nodes that waited (the first node of each refused
pair); without each refused pair's second node. The first trial that gives the same instructions as the forced match,
with every pair of the trimmed lines holding, replaces the line (`# trimmed a directive applied in part (...): OLD ->
NEW`, and a `# trimmed` comment in the file). With none, the line stays and `# WARNING: kept a directive applied in
part` says so. 0x4e85d0's old chain is written as `20 < 10 < 16` and `15 < 17`, which replay all applied, bdiff 0.
Probe: sched.c `args` `4<6<2` (PARTLY) against its own forced code is written as `4 < 2` (the run `4 < 6` alone leaves
2 first, since what the chain forced is 4 before 2), replayed all applied, bdiff 0.

**Slots: the frame check.** The slot derive reads the original's offsets twice, by the original's own push depth
(c2slots `orig_map`, a fitted shift per region) and, in an ESP frame, by our push depth at each aligned instruction
(slotwant's `orig_keys_ourdepth`, the reading `slotwant --diag` uses), and keeps per element the better-voted one.
It prints `# slots against ORIG: frame N (ours M), K of our elements seen in its code, J at our offset`, and derives
nothing for an element already at the original's offset (our listing's or the model's) or for a parameter (its home
is fixed). Why M&B 0x507400 (`_n$96391 -260`), 0x4fc820 (`_v$...`, six `_n$` lines) and 0x50ec40 (`_dt$ 4`) got slot
lines for frames that were already the original's: the original's push-depth walk loses or misreads a push in a
stretch (a cdecl cleanup merged across calls, a by-value argument), which shifts the keys of every element used in
that stretch by 4..24 bytes, all with full votes (0x50ec40 `_dt$`: key above the return address, read as a parameter
area; 0x507400 `_n$96391` 24 bytes off); the derive used that reading alone and compared it with the model. Read
with our depth, every element of the three is at our offset (125 of 125, 34 of 34, 4 of 4), so nothing is derived:
0x507400's forced code is bdiff 5 (unforced 5) instead of 8 with the bogus applied move.

### Cascades, XMM origins, source levers (spore-decomp's c2force misses, 2026-12-03)

A derived line is read on one compile and forced on another, and forcing it can knock off choices that stock c2
already had equal to the original's. The derive now checks for that itself.

- **The scratch-rotation cascade** (`scratch_cascade`). A forced eax / ecx / edx pick moves RegAssign's cursor as a
  rotation pick of that register would, so a later pick that stock had right can rotate to another register. After
  the scratch lines are derived, each round compiles with them and re-pins the earliest pick that stock had equal to
  the original's and that moved (`#   scratch F tN REG   (re-pinned: pick n, ...)`), until none moved (a fixed point)
  or 6 rounds (the last re-pins every pick that moved), within `--budget`. Picks are matched across compiles by
  their name (`tN`, `tN#k`): a forced pick moves registers, not temps. Spore 0x0083f790 (FileParser_ParseFiles): the
  derive gave `t245 eax`, `t228 ecx` and two order chains, STUCK at bdiff 14; with the re-pin `t227 ecx` (pick 18,
  stock ecx = retail's, edx with the two lines forced) the order derive runs on the right picks and the result is
  MATCH (bdiff 0) with one order chain. The scratch kind's lines are also tried one at a time in the leave-out
  check (up to 8 lines): they interact through the cursor, and a pick derived from a tied vote can knock later ones
  off (Spore 0x007d4730: without `t311 eax`, bdiff 23 -> 15).
- **The reg side** (`reg_cascade`). One compile with the derived reg lines; a value whose every regmap vote agreed
  with stock's register (`AGREE`) and whose colouring moved is re-pinned (`reg F VAR[#k] REG (re-pinned ...)`,
  repeated while re-pins move others, 3 compiles at most). A callee-saved register stock and the original both save
  (`pop REG`) that the forced code no longer saves (Spore 0x00ba85c0: `reg compare ebp` is right for compare, but
  stock had compare in ebx and nothing else takes ebx, so retail's push ebx / pop ebx vanish) gets a trial without
  the derived lines that moved a value off it. The best of the trials by (bdiff, rdiff) is kept, the lines as derived
  on a tie; a line left out is a `# dropped:` block. (0x00ba85c0: without the line bdiff 38, with it 34: kept; the
  value retail keeps in ebx, `12 - first`, is not in our source at all.)
- **XMM temps** (`c2scratch.origins`). regmap's XMM rows for temps that take their register from a source operand
  (`mulss xmm1=t322 <- xmm1=_vdz ...`, the destination of a two-address SSE op) were skipped as "no web named t322",
  read as a renumbering; the cause was that the origin table covered integer registers only. It now covers xmm0..7
  (and the scalar views xmm0s / d / l), so the skip says where the register comes from and names the Color web
  (`it takes its register from _vdz`); a web with no votes of its own gets a trial `reg` line (at most 3 webs, 2
  compiles each; Spore 0x006c8d80 `vdz xmm3`). The regmap compile and the base compile were the same IL already (a
  `--derive reg` run with no other line shows the same skips): no line was read on another compile.
- **IL names in `scratch` lines.** `c2trace.py scratch` prints a pick's IL name with `[temp tN in the final code]`
  beside it; the DLL matches tN. A given `scratch F t235 REG` naming the IL name of one pick is mapped to its tN
  (`# scratch t235 edx: t235 is the IL name at pick time; ... t89: ... used`), from one scratch trace with the other
  given lines forced.
- **The build in every hint.** Each command a printed hint quotes (`schedwant.py`, `c2trace.py ...`, `icount.py`,
  `realize.py`, `slotwant.py`, ...) carries `--c2 B` of the run; schedwant prints the build it uses first (without
  `--c2` / C2_BUILD it is 14.00).
- **Source levers for the order left over.** A STUCK verdict whose residual has `order` (with a derive) runs
  schedwant on the STOCK compile (no directive file, no inline / flow lines: its levers are stock-source edits; same
  source, flags and build) and prints each region's WANTED perturbations with a one-line meaning (`ns:1-1` one fewer
  use of lex 1's result in the region, `cut:2>3(anti)` a register reuse gone, `unalias:14` lex 14 stops aliasing:
  Spore 0x0083f790's fix was a typed `Server::MessageSend` call instead of a hand-cast vtable call). Region and lex
  numbers are the stock compile's, not those of the forced compile's order lines. --json `source_levers`: [{region,
  lever, meaning}], or a string saying why none were read (the --budget deadline, a schedwant failure).

Spore rows, derive (`--minimize`, cl 15.00) before / after: 0x0083f790 STUCK 14 -> MATCH 0; 0x007d4730 STUCK 23 -> 15;
0x006c8d80 342 -> 332; 0x006c9750 342 -> 334; 0x00ba85c0 33 -> 33 (the check runs and keeps the line).
Probes: tests/probes/c2force_cascade.py on tests/data/c2force/cascade.c (copy6: one forced pick flips five; keep3:
`reg x ebx` moves y), on 15.00, 14.00, 13.10.3077 and 13.10.3052.

### Pair trials: moves that only help together (`--pairs N`, 2026-12-03)

Every derive search is greedy: the vote kinds (reg, slot, colour, scratch, order, swap) are derived all at once and
drop_worse leaves a kind, then single lines, out when the code is closer without them; the searches (the reg web
search, colour membership, unspill, fpreg, spill; on x64 the register, slot and colour searches) try one move at a
time on top of the kept ones, after an all-at-once trial where they have one. Two moves that only help together,
each refused or worse alone, were found only when the all-at-once trial worked, and a third, wrong line in that
trial loses them both. The **pair stage** runs after each search and after drop_worse's checks:

- **Candidates**: the moves the search did not keep, best first: the closest alone (its trial's bdiff, rdiff) in a
  search, the vote order for drop_worse's lines (regmap's most-voted value first), the last step's moves first on
  x64. The top N (`--pairs N`, default 6: 15 pairs) are tried in pairs on top of what the search kept.
- **The swap**: a move refused `interferes` is tried first with the move that frees its register: the value that
  holds it (x86 `holder`: the earlier colouring that took the register; x64 `holder64`: the candidate processed
  before whose region holds it) to the register the refused one kept. For drop_worse that is each derived reg line
  of the kept set refused interferes in its best compile; for the x64 register search each proposed move refused
  alone. The holder's move needs no vote of its own: x64's register map often proposes none for it.
- **Kept** when the pair's score is below the search's best (bdiff then rdiff; x64 edits, mapcost, byte errors) and
  both lines held in that compile (applied, or c2's own choice once the other is forced; never refused or not
  reached). Each line of a kept pair is then tried alone, and one alone as close is kept alone (`(of the pair A + B,
  this one alone is as close)`); later pairs are tried on top of the kept ones. A line drop_worse dropped and a pair
  put back loses its `# dropped:` note. On x64 a kept pair starts the greedy steps again (at most 3 rounds), since
  the new compile's map proposes other moves.
- **Bounded**: at most 16 trial compiles per search (PAIR_CAP), none past `--budget` (`# budget: the rest of the
  pair trials (...) not done`), within x64's `--max-compiles`. Trials are ccache hits when the set was compiled
  before (drop_worse's memo too). One per kind in drop_worse, upstream first (reg, slot, colour, scratch, order,
  swap); a kind with fewer than two lines left out and no refused line is skipped without a compile.
- **Report**: `# pair kept (WHAT): LINES (bdiff A rdiff B -> C D)` per kept pair, and `# pair trials (WHAT): N
  move(s) not kept alone, P pair(s) (H of them a refused move with its register's holder), T trial compile(s);
  kept: ...` per stage; `--json` `pairs`: `{n, tried, kept: [lines], stages}`. `--pairs 0` turns it off.

Kinds that pair already: `sswap` / pair_slots (two elements that trade slots: the derive completes a slot line
with the other element's) and the hold on refused pairs below (the not-ready pairs of an order chain) are left as
they are; the pair stage over drop_worse's slot and order lines tries pairs of whole lines, not those. The flow
derive (`--derive flow`) has no pair stage: its flips rename the order regions (remap_orders) and are bounded by
`--flow-cap` / `--flow-time` already. The x86 scratch cascade (re-pinning picks the forced ones rotate) is a fixed
point of its own and runs before drop_worse; the pair stage then sees its lines like any other.

Probes (tests/probes/c2force_pairs.py on tests/data/c2force/pairs.c and pairs64.cpp; 13.10.3052, 13.10.3077,
14.00, 15.00 and 17.00):

- `trade` (x86): the original is trade with its two values x and y in each other's callee-saved register. A file
  with both lines and a wrong third one (`reg w` to the free callee-saved register: w has ten uses) given back
  with `--derive reg --revise` (a later round judging its lines): all three are worse than none (14.00: bdiff 23
  against 17), so drop_worse leaves the kind out: STUCK, bdiff 17, with `--pairs 0`. The pair trials try (x, y)
  first: bdiff 0; x alone is as close (y then takes x's register by itself): `# pair kept ...: reg _trade x ebx`,
  MATCH.
- `trade`, the swap: the file holds only the line of the value coloured later (14.00: `reg y edi`), refused
  `interferes` (x holds edi), and `--derive scratch --revise` judges it without deriving a reg line beside it:
  STUCK, bdiff 17, without pairs; with them the holder's move `reg x ebx` (the register y kept) is tried with it:
  MATCH, both lines written.
- `trade64` (17.00): the original is trade64 with c$1 in rbp and z$1 in rsi. The register map proposes one move,
  w$1 -> rdi, refused alone (z$1 holds edi), and nothing else: the greedy search derives nothing (edits 15). The
  pair stage tries the refused move with z$1's move to rsi (the register w$1 kept): z$1 alone is as close (15 -> 6
  edits); on that compile the map proposes c$1 -> rbp, the next greedy step keeps it: edits 0, `c$1=rbp z$1=rsi`.

Real rows, the full derive (no `--directives`; `--derive reg,slot,colour,unspill,scratch,order,fpreg,spill`, fpreg
on 13.10 only; `--jobs 1 --budget 1500`), `--pairs 0` first, then the default on the same keep cache, so the second
run's new compiles are the pair trials' cost:

| rows | --pairs 0 | --pairs 6 | pair trials (compiles) |
|---|---|---|---|
| M&B (13.10.3052), 12 rows of match/c2force | 6 MATCH, 2 STUCK (bdiff 4, 2), 1 NOTHING_DERIVED (4), 3 NOT_ELIGIBLE | the same | none ran: no kind had two lines left out or a kept reg line refused `interferes` (0 compiles) |
| Spore (15.00), 9 STUCK rows of the c2force misses | STUCK, bdiff 15, 33, 9, 10, 12, 16, 13, 20, 21 | 0x00987590 **9 -> 5** (rdiff 7 -> 6), the rest the same | 3 rows ran a stage: 0x00987590 12 trials (13 compiles; a dropped order chain put back), 0x00bc8970 6, 0x007d4730 1, 0x00ba85c0 1 (nothing kept); 6 rows none |

So on these rows the stage is cheap (0 compiles where nothing qualifies, 1 to 13 where it does) and rarely the
difference: the greedy derive's misses here are mostly outside a pair of its own moves (frame, instruction count,
order the derive misplaces). 0x00987590's gain is one order chain drop_worse had left out with its kind, whose
partner in the pair turned out unneeded (`this one alone is as close`).

### The derive's written set, hold on refused pairs, progress, budget, failure messages (2026-11-30)

**No line a replay refuses.** `--write-directives` leaves out every line the forced compile refused, did not reach
or could not read, and writes it as a comment with the reason, the report's own lines for it: `# REFUSED: LINE` (or
`# NOT REACHED:`, `# BAD:`, `# SAME:` for a flow line that was c2's choice), then `#   ...` lines: the head line, each
`refused A<B: not-ready (lex A waits on unissued lex P)` pair and, for an order chain refused not-ready, the region's
`BLOCKS cut:X>Y` edges from the dagdiff (the source change that removes the edge: `schedwant` `cut:X>Y` /
`unalias:X`). A chain applied in part (PARTLY) is trimmed whether or not the forced code matches: tried left out (only
when it forced no pick and held nothing), cut at its refused pairs, without the nodes that waited, without each
refused pair's second node, and last as its nodes in the order they issued; the first trial that gives the forced
compile's instructions with every kept pair holding replaces it (`# trimmed (applied in part; ...)` with the refused
pairs). One with no such trial stays, with `# WARNING: kept a directive applied in part`. Then the kept set is
compiled once more (`# the written set ... re-verified (one compile)`; skipped when the last trim trial was that set):
it must give the forced compile's instructions, so `--directives FILE` reproduces the forced bytes; if it does not
(a refused line had an effect), every line is kept with a WARNING. sched.c `args` with `order 4<2` and `order 6<2`:
the file is `order _args 0 4 < 2` and `# REFUSED: order _args 0 6 < 2` / `#   refused 6<2: not-ready (lex 6 waits on
unissued lex 2)`; the replay is all applied, bdiff 0 against the first forced compile. `order 4<6<2` without
`--asm-vs` is written as `4 < 2`.

**Hold on pairs refused not-ready.** After the closure, drop_worse reads the not-ready refusals of the derived
chains from its best compile (`# order pairs refused not-ready in the derived chains: r9 3<2 (lex 3 waits on 2) ..`;
the DLL logs a refusal per pick, so a pair is (the waiting node, the node c2 picked)). A pair A<B is a hold
candidate when neither A nor any unissued node P it waits on is a DAG successor of B (P = B is out too: A waits on B
itself), read on the order derive's DAG (dag_preds, transitively). Two trials: the chains plus a `hold R A < B` line
per candidate pair, then the chains with candidates as whole hold chains; the first that lowers bdiff + rdiff is kept
(`# hold lines for the refused pairs: bdiff X rdiff Y -> ..., kept:`), `#   no hold line: every blocking node waits
on the later node through our DAG` when none qualifies. Probe: sched.c `args`, the original forced with `hold 5<6`,
a derived `order 5<6` refused not-ready (5 waits on the push 3, not a successor of 6): kept as `hold _args 0 5 < 6`,
bdiff 4 -> 0. M&B 0x51a420 (today's source): every r9 pair waits on node 2 or a successor of it (`3<2 (lex 3 waits on
2)`, `9<2 (waits on 5,7,8)`, 2 > 5 in the DAG), so no hold qualifies there now; its landed file is `reg g#1 ebp` and
one r7 chain.

**Progress, cost, `--budget`, `--jobs`.** Each phase prints one line to stderr, flushed: `c2force: [94.9 s] check 1:
every derived directive (7 compile(s), 1 cached)` (base compile, each derive kind, each drop_worse check, the forced
compile, trim, verify, minimize trials; c2trace.STATS counts the traced compiles and ccache hits). Where a derive's
compiles went (M&B 0x51a420, 13.10.3052, local wine, a cold cache, before): base 8 s, the swap trace 47 s (every
function of the unit), slots, slot pair, regmap, scratch, sched, an fpreg base score with nothing to try, then 13
drop_worse checks of 6 to 9 s each, 4 of them for 3 slot lines all refused `noslot`. Changes: a search with no
candidate compiles nothing (fpreg, spill); drop_worse reads from its best compile's log which derived lines did
nothing (`noops`: reg / slot / scratch refused, not reached or c2's own choice, an order chain that forced no pick)
and does not compile a kind or line whose leaving out cannot change the code (`# the derived slot directive(s) did
nothing in the forced compile ...`); with `--jobs N` (default 2) the first unforced traces (the swap derive's, regmap's,
the slots') run at once, and drop_worse's and trim's independent trials are compiled together (speculative: a trial
made stale by an earlier drop is compiled again; compile_one passes its directive file to `run_trace(force=)`, not
through the environment, so threads do not mix their files). `--jobs 1` keeps one compile at a time (a host whose
cores are all busy: 40 sessions on 32 cores). Identical directive sets were already ccache hits (key: source and
includes, flags, trace config, both DLLs, the directive file's text). `--budget SEC`: no derive kind starts past the
deadline, searches (k / web, member, fpreg, spill, unspill, flow) and drop_worse / trim / minimize stop starting
compiles, the forced compile and report still run, and what was left out is printed (`# budget: the order derive not
done`) and written into the file (`# budget: the derive stopped at the --budget deadline (100 s); not done: ...`).
Measured (local wine, a cold cache per run, this laptop under other sessions' load, so wall times are noisy; the compile counts are not): Spore 0068dd10 (15.00) 14 -> 11 traced compiles, 14.4 s -> 10.6 s (`--jobs 1`) / 10.1 s (`--jobs 2`); M&B 0x51a420 (13.10.3052) 20 compiles before, 19 after of which 4 are the new trim of the r9 chain applied in part (15 for the same derive and checks), 188 s before; after 229 s (`--jobs 2`) and 305 s (`--jobs 1`), both with the load average at 9 to 14 and single compiles at 14 to 17 s instead of 6 to 7 (the swap trace 52 s and 149 s): under wine the parallel compiles share one wineserver, so `--jobs` gains little there. What the M&B file gains: r9's chain, PARTLY before (a replay fails c2force_chk), is written as its issued order `1 < 4 < 2 < 3 < 5 < 6 < 8 < 10 < 7 < 9 < 11`, and the replay is 7 of 7 applied, bdiff 4 rdiff 1 as the derive's forced compile. For a 120 s shell timeout the lever is `--budget`, not speed: a large unit's swap trace alone can take a minute.

**Failure messages that name the construct or the tool.**
- `mixed votes`: the skip line says which coloured webs of the value want which register (a vote is cast at a use
  in our register R, so it belongs to the colourings that got R): `t1211 has 4 coloured webs (#1 eax #2 eax ..), and
  the votes differ per web: #1,#2 (eax) wants esi (3 votes) ...; reg FUNC t1211#k REG moves the k-th colouring only
  (the derive's web search tries them next)`; for one web, a split (`c2trace.py regs --why`, `rasim want`).
- `reg VAR ebp`: when the original's prologue has `mov ebp, esp` the derive writes no ebp line (`skip VAR -> ebp: the
  original uses ebp as its frame pointer ...`): its ebp holds no value, so those votes paired our register with its
  frame base; a frame-kind difference (alloca, a stack aligned beyond 4, __try / setjmp, inline asm naming ebp,
  /Oy-), which no directive changes. A `reg VAR ebp` refused `reserved` or not reached in a function whose own
  prologue sets up ebp says ebp is the frame pointer there (_regAvail has no ebp: no web can get it).
- `outside these choices` / `still N from the original`: rest_kinds names what is left, each with its tool (the
  cannot-force table of AGENTS.md): frame size (`sub esp, N` differs: slotwant `--diag` / `--want`,
  csplit / cjoin), frame kind (ebp frame on one side), instructions on one side only (icount.py; realize.py edit
  `keep:VAR` for a dead store; a spill split: regs / rasim), block layout (aligned jumps to other targets: `c2trace.py
  il --diff`, `--derive flow`, `merges --pairs`), issue order (schedwant), register reads (regmap, rasim, `c2trace.py
  scratch --why`), displacements (`c2trace.py slots --orig`, framefields), alignment pads (loopheads).
- `reg tN` not reached: `temp names are per source and per compile (an edit to the function, other flags or a forced
  choice upstream renumbers them) ... re-derive after editing ... The nearest temps with a web here: t130 t132 ..`.

### The derive as a tool: `--json`, exit statuses, eligibility, `--rounds`, `--minimize`, `--target` (audit, 2026-11-30)

From davurphy's audit of c2force (items C1 to C5; their commits, ported 2026-12-01), for a wrapper that runs the
derive and must tell its outcomes apart. All x86; with `--budget SEC` and `--jobs N` above they make one set of
options:

- **Kinds are checked.** `--derive` takes `inline,swap,reg,slot,colour,unspill,scratch,flow,order,fpreg,spill`; an unknown
  name (a typo: `--derive scrach`) is exit 1 before any compile, and `--derive` without `--asm-vs` too. The run prints
  `# derive: KINDS` (with `not run: K (c2 B has no ... decision point)` for the kinds the build lacks) and `# kinds
  that ran: ...`; "nothing derived" quotes only what ran.
- **Eligibility, before deriving.** `# eligibility against ORIG (the original's / ours): N / M instructions, calls,
  conditional branches, returns`: when the calls or conditional branches differ no register, slot, scratch or order
  choice can close the gap, so nothing is derived and the exit status is 4 (NOT_ELIGIBLE); `--force-eligible` or
  `--derive ...,flow` (block merges and copies can) derives anyway. An instruction count difference alone is a
  warning (a forced register can add or drop a save or a copy). Data the source puts in the code (`__asm _emit`: M&B's WinLicense markers, `jmp short` over "WL  ", an id, a zero dword, "WL  ") is not counted on either side: our listing's `DB` lines are data (a one-byte `DB 87` used to decode as `push edi`), and in the original's disassembly the marker's jmp and the garbage after it are data (2026-12-04; WinMain 0x4d9450 then counts 253 / 253).
- **Exit statuses** (`EXIT`): 0 MATCH (forced bdiff 0; with nothing to force, the unforced code), 1 a usage or setup
  error, 2 a compile failed, 3 PAD (test only), 4 NOT_ELIGIBLE, 5 STUCK / NOTHING_DERIVED (bdiff above 0, with the
  residual class), 6 TARGET (the written file breaks `--target`), 7 REVIEW (bdiff 0, but the return-value or the
  register-argument review below flagged it: not an equivalent). The last line is `# verdict: V (exit N)`.
- **`--json FILE`**: the run's record however it ends (a usage error too): verdict, exit, bdiff / rdiff (forced and
  unforced), eligibility counts, residual (`class`: the first of frame, frame-kind, icount, layout, order, register,
  fields, pad, else other; `classes`; `detail`), kinds asked / ran / not run, lines, file, compiles / cached /
  seconds, skipped (budget), target_problems, return_review (kind, how, review, note), call_review (how, calls,
  helpers, review, note) and `rounds` (one entry per round).
- **`--rounds N`** (1 to 4): the derive again on the previous round's file (`--directives FILE --derive KINDS
  --revise`, each round its own process), until bdiff 0, bdiff stops falling, the directive set repeats, or a round
  ends in another status (its verdict is the run's). The best round's file is written; a REVIEW round counts as a
  bdiff-0 round and its verdict (7) is the run's. **`--revise`** (with given lines and `--derive`): the given lines
  are judged with the derived ones (left out when the code is closer without them), and a given order chain whose
  region still differs is derived again without it and replaced.
- **`--minimize`** repeats its line pass and chain pass to a fixed point (at most 4 passes; one greedy pass could
  keep a line a later removal made unneeded), keeps a trial only when bdiff is 0 *and* every order / hold pair holds
  (a shortened chain applied in part replays as PARTLY), and memoises trials.
- **`--pairs N`** (default 6, 0 = off): the pair trials after each search and after the leave-out checks
  (section "Pair trials" above); `--json` `pairs` = `{n, tried, kept, stages}`. A later round (`--rounds`) gets the
  same N.
- **Dropped lines are not derived again.** A file's `# dropped: LINE` blocks (and `# REFUSED:` / `# NOT REACHED:` /
  `# BAD:` / `# SAME:` / `# trimmed (...)`) are read when it is given back: a later round skips those lines
  (`#   skip LINE: dropped in FILE`) and carries the blocks into the file it writes. drop_worse writes `# dropped:`
  for each line it leaves out, with why.
- **Guessed reg pairs line by line.** reg_targets names every web of a name in the register it moves off (`pNode#1
  edi`, `pNode#2 edi`) when it cannot tell which one the original moved; drop_worse tries each such line alone and
  drops one that makes the code worse (spore 0x00de74c0: once `#2` reached its web, it took bdiff 0 to 6).
- **`--target upstream4`**: write only what spore-decomp's replay (its vendored c2trace.c) reads: kinds reg, scratch,
  slot, order (never `hold`: a chain that would become one is a `# dropped:` block), at most 64 lines, 511 bytes a
  line (long comments wrapped), a FUNC of 255 characters; a file that breaks one is exit 6. Those limits are that
  replay's, not this DLL's (512 lines a kind, 4096-character FUNC, 32767-byte lines).

Tests: tests/probes/c2force_derive.py (99 checks on 14.00, offline and compiled on tests/data/c2force/sched.c).

## Big functions: cheap units, parallel searches, region scoring, follow-ups (2026-12-08)

Mount & Blade Agent::move_step (5,758 bytes, 1,794 instructions, 200 basic blocks) took 55 minutes and 155 compiles to end
STUCK at bdiff 1,244 with nothing to act on. Four changes, each behind an option; small functions behave as before.

**Cheap units (`--cheap auto|full|pch|trim|pch+trim`, tools/c2fcheap.py).** (Not in the derive since 2026-12-31, when it moved
to the engine: every trial compiles the full unit, `# unit: full`. The front end runs once for all of them. What follows
describes the Python derive.) Trial compiles of a derive use a cheapunit
unit (the one rwsweep's `--cheap` uses): a precompiled header of the text before the function and / or the definitions
it does not reach removed. A unit is taken only after its compile of the base matches the full unit's: the function's
code bytes, the offsets of its relocations, the registered values' names, and the frame elements' and temporaries'
names. Names matter because a directive names them: `_var$119076` is a scope counter the precompiled header keeps, but
`$T185919` counts the code generated for the functions before this one, which a cheap unit does not generate. When every
`$T` differs by one constant the unit is taken with that **delta** (`# unit: ... its $T temporaries are the full unit's
+1912`); the run works in the cheap names, directive files it is given are translated to them, and what it leaves
(the written file, KEEP/forced) is translated back. `trim` units shift scope numbers and are refused. KEEP/base and
KEEP/forced are always the full unit. `# unit trial:` lines report each candidate, `--json` `cheap`. Replays of a
file (no derive) and `--run` use the full unit.

**`--jobs N`.** The pair trials (the next N pairs compile together; one made stale by a kept pair is discarded) and the
reg-web, fpreg, spill, prio, colour-membership and riscify searches (`spec_scan`: the next N moves are evaluated on the
same state and taken in order; after a keep the rest of the batch is evaluated again) run in parallel with the serial
result. Each parallel worker has its own trial directory.

**Region scoring (`--score auto|whole|regions`, tools/c2fregions.py).** Whole-function bdiff lets a few dozen missing
instructions decide every search. Regions are the original's basic blocks, aligned once against ours (masked shapes).
At the unforced compile a block is *shape-equal* (the same mnemonics in the same order), *order-only* (the same
multiset) or *structural*. A trial's score is the sum over blocks of bdiff and rdiff of the block's instructions;
a block worse than unforced counts double (a directive that fixes one block and breaks another is not kept for the
first); a structural block counts its unforced score (frozen) unless a choice (a spill, an x87 choice) makes it
shape-equal. `auto`: regions from 500 original instructions when there are both kinds of block. The verdict stays the
whole function's. The report: `# regions: N of M regions shape-equal when forced (K at the unforced compile) ... L of
those exact; S structural`, the structural spans with the original's address ranges and instruction counts, and the
STUCK verdict says `forced-equal except structure: ... of ... regions exact`. Classification of the report is made on the
forced listing (a spill can make a block shape-equal), the searches' on the base.

**Follow-ups (`--follow auto|on|off`, tools/c2ffollow.py).** On a STUCK end under a derive: slotwant `--want with:A,B` for
the slot moves skipped as a `cjoin` conflict (at most `--follow-cap` 3, its levers printed), and, when the residual has
`icount`, icount with its runs sorted into the structural spans (extra by our offset, missing by original address,
with source lines). `--follow-time` (600 s) bounds both; a failure is a printed line. Later rounds and the prio guard's
no-prio twin skip it.

## Return values: the void / eax review (audit R1, 2026-12-01)

A forced choice also decides things our source leaves open. **In a function our source declares `void`, a
`scratch ... eax` or `reg VAR eax` line can leave a value in eax up to the `ret`**, so the forced bytes equal a
retail that *returns* that value, while our source drops it. The audit found 11 such Spore rows; on 0x00ebbd70
adding `return o` makes stock cl produce the forced code (one instruction in another place). Byte equality says
nothing about it, so c2force checks it on every forced compile (x86 and cl 17.00 x64) and never calls such a row an
equivalent:

```text
# REVIEW: retail returns a value in eax; our source returns void (ret at +0x21 (last written at 11,4); `reg _sum s
#   eax` gives eax). Byte equality can hide a missing return value: check retail's callers ...
# not an equivalent: the bytes match, but our source drops a value retail returns ...; verdict REVIEW
# verdict: REVIEW (exit 7)
```

How it decides:
- **Which register holds a value the function computed, at each `ret`** (`ret_writers`): a data-flow pass over the
  instructions from the entry, following jumps (a jump out of the function is a tail call and ends its path; a
  switch jump reaches every block start no fall-through reaches), records which instruction last wrote eax (any of
  eax / ax / al / ah, named or implicit: mul, div, cdq, lods, cmpxchg ...) on the paths to each ret; a call (it
  clobbers the return registers) or no write (the caller's value) on any path means the ret holds no value of the
  function's own. Run on the forced code, the original's (`--asm-vs`) and the unforced code.
- **Our return type**, from c2's IL at Lower (one traced compile, only when some ret holds a value): no `OPRET` and
  an `OPEXIT` = void; else the OPRET operand's type (1004 int, 1008 / 2008 a 64-bit value, 4xxx / 5xxx x87, e0xx
  SSE, 6xxx a struct: an 8-byte one in edx:eax). The outputs each type uses: x86 void none, 32-bit int eax, 64-bit
  edx:eax, x87 none of eax / edx; x64 void none, int rax, float xmm0.
- **REVIEW** (verdict 7 at bdiff 0, never an equivalent) when an output our type does not use holds a value of the
  function's own at a ret in the forced code and in the original's, and forcing put it there: the unforced compile
  leaves no value of its own there, or another one (other instructions write it last: forcing `s` into eax and `i`
  into ecx swaps the two in place, so the writers keep their addresses and change their text), or rets that do not
  pair up. A kept `reg` / `scratch` line giving that register is named, but on its own decides only beside a slot or
  colour line (which can change what a frame operand holds while the text stays): M&B 0x51ee80 has two `scratch ...
  eax` picks early on and ends with `mov eax, [esp+0x10]`, the loop bound reloaded, as the unforced compile does: a
  NOTE. edx is reviewed only beside a 32-bit return in eax (the high half of a 64-bit value our source drops); a void
  function's edx adds nothing.
- **NOTE** (no change of verdict) when stock cl leaves the same value there too: a temporary's last write, not a
  forced choice (eax as a loop counter at the end of a void function). Byte-exact stock rows have the same open
  question and are outside c2force.
- Without `--asm-vs` the REVIEW line is printed (whether retail leaves it is not checked) and the exit stays 0.
- **The x87 stack is not checked**: its depth at the ret comes from the IL (no forced choice pushes or pops), so a
  float retail returns and our source does not is an instruction count difference, never hidden by forcing.

What to do with a REVIEW row: read retail's callers (do they read eax after the call, or pass it on to their own
caller? davurphy's wrapper c2force_auto.py follows every caller up to 3 levels), run the behavioural tester on stock
vs retail, and add the return value to the source when they read it; a dead temporary can be shown dead the same way.

**The general rule, and the other places.** A forced pick can paper over a semantic difference wherever the ABI
makes a register an output that the callee or caller reads, while our source's value there is dead: the bytes then
carry retail's live value and our source has no use for it. The return registers at a `ret` are the case checked
above. The others:
- **Register arguments at a call**: ecx for a `__thiscall` callee, ecx / edx for `__fastcall`, x64 rcx, rdx, r8, r9
  (xmm0..3 for floats). Checked since 2026-12-03: the next section.
- **eax / edx after a call**, read by our code where our callee returns void: not possible, c2 never reads a register
  its IL does not define.
- **Callee-saved registers** (ebx, esi, edi, ebp; x64 rbx, rbp, rsi, rdi, r12..r15, xmm6..15) at a `ret`: c2 saves
  every one it uses whatever the pick, so they are never an output; nothing to paper over.
- **The x87 stack and the flags**: fixed by the IL (depth, compares), not by a pick.

So the return value and register arguments are the two holes, and both are checked; only the return value has a
recorded case (Spore 0x00ebbd70).

**Mount & Blade's rows** (2026-12-01; their 20 recorded c2force rows, match/c2force/*.c2force, replayed with
`--directives` and `--asm-vs` of retail's bytes on 13.10.3052): no REVIEW. 12 are void; 7 of those leave a value of
their own in eax at a ret in retail and in the forced code, each written there by the same instructions in the
unforced compile, so a NOTE: 0x465e70, 0x51ee80 (eax the loop bound reloaded, its `scratch ... eax` lines are earlier
picks), 0x4dc350, 0x4b71e0, 0x43f560 (eax = the `dir_out` parameter, from loading it to store through it: retail may
well return it, but stock cl puts it there too, so no forced choice hides it), 0x4c25e0, 0x437290. The first version
of the rule (any line giving eax, or other writer text) flagged 0x51ee80 and 0x43f560; the writers are compared by
the listing's text with frame operands by name since (a moved push changes `[esp+28]` to `[esp+36]`). 3 rows are
`STUCK` on c2force's own aligned score against a listing of the function's whole extent (0x49b930, 0x4d9450,
0x52ba10); their checker decides those with run_all's byte rule, not bdiff.

Tests: tests/probes/c2force_retval.py, tests/data/c2force/retval.c: `sum` (void) and `sum_r` (the same body returning
s); stock cl gives sum s in ecx, i in eax and sum_r the reverse; `--derive reg` on sum against sum_r's bytes reaches
bdiff 0 and is REVIEW (exit 7); sum_r forced to its own registers is MATCH with no review; offline checks of the data
flow, the IL reading and the rule.

## Register arguments at a call: the second hole (2026-12-03)

The return value's hole, at a call. **If our source declares a callee with fewer register arguments than retail's**
(a free function where retail calls a method, a missing parameter of a `__fastcall`), a value whose last use is
before the call can be forced into ecx (or edx; x64 rcx, rdx, r8, r9, xmm0..3) and stay there at the call: the call's
bytes match, retail's callee reads it, ours takes nothing. Eligibility does not catch it (a register argument adds no
push), and a TU-local callee's binding is the audit's R3 (davurphy's callcontract checks callee declarations against
retail's callers). c2force checks it on every forced compile (x86 and cl 17.00 x64), beside the return value:

```text
# REVIEW: retail's call may pass a value in ecx; our source's callee takes nothing there (call `_h` at +0x1f (ecx
#   last written by `add ecx, eax`; `xor ecx, ecx`); `reg _acc s ecx` gives ecx; the unforced compile leaves another
#   value there (...): a forced choice put it there). Byte equality can hide a missing argument: check retail's
#   callee (does it read ecx: a __thiscall / __fastcall function, a method, a missing parameter?) ...
# not an equivalent: the bytes match, but retail's call may pass an argument our callee does not take (the REVIEW
#   line above); verdict REVIEW
# verdict: REVIEW (exit 7)
```

How it decides:
- **Which registers our call passes** (`our_calls`, one traced compile, only when some call has an argument register
  written by the function before it): c2's IL at `dop2_PostLowerPreRegAllocGlobalOpts`, the first pass after
  lowering, where each call tuple names its register sources (`call ... <- ?m@C@@QAEXH@Z ecx=t64 ...`). That covers
  every convention and every kind of call (direct, through a named pointer, virtual) without decoding names; an
  `__int64` argument of a `__fastcall` goes on the stack and the IL shows it so. The run's inline lines apply
  (C2FORCE_MORE), so the IL's calls are the forced compile's. Each call of the forced listing is paired with the IL's
  by its callee: the listing's operand (x86: `_h`, `@hf@4`, `?m@C@@QAEXH@Z`, `mem:SYM` through a named pointer,
  `indirect` through a register or an address) or, on x64, the object's relocation at the call; indirect calls by
  their order (when the counts differ, the union of what they pass). A call the IL has no tuple for is a helper c2
  adds after lowering (`__security_check_cookie`, `__chkstk`, `__ftol2`): its convention is fixed and retail's call is
  the same helper, so it is not reviewed (`--json` lists them as `helpers`).
- **What is reviewed**: x86 ecx and edx (`__thiscall` passes ecx, `__fastcall` ecx then edx); x64 the four argument
  slots, each by its integer and its xmm register (rcx / xmm0, rdx / xmm1, r8 / xmm2, r9 / xmm3); a slot our call
  passes in either register is not reviewed.
- **Which instruction last wrote each register before the call** (`call_writers`): ret_writers' data flow, stopped
  at calls instead of rets (a call kills the register, a `pop ecx` cleaning a cdecl call's argument is no value; rep,
  loop, cpuid write ecx), on the forced code, the original's (`--asm-vs`, the same call in call order) and the
  unforced compile (the same callee's same occurrence; with inline lines the inline-only compile, as the return
  review).
- **Not an argument, whatever the writers**: the value is this call's own operand (pushed as a stack argument after
  its last write, `lea ecx, _buf$; push ecx; call _f`, or read by the call, `call dword ptr [edx+8]` through a
  vtable), or a half of a 64-bit value (written by adc / sbb, or by add / sub whose carry an adc / sbb before the call
  takes: no x86 convention passes an `__int64` in ecx:edx).
- **REVIEW** (verdict 7 at bdiff 0, never an equivalent) when the forced code and the original's call both leave the
  register written by the function and forcing put it there: the unforced compile leaves no value of its own there,
  or another one (other writer text, compared with frame operands by name); a kept `reg` / `scratch` line giving the
  register decides on its own only beside a slot or colour line, as in the return review.
- **NOTE** (no change of verdict) when stock cl leaves the same value there too (a temporary's last write before the
  call), and for **edx at a call to a `__thiscall` member of ours** (its decorated name says `__thiscall`, or a
  virtual call passing ecx alone) even when forcing put it there: retail's callee reads edx only if it is a
  `__fastcall` method, which our declaration of the member says it is not. The NOTE names the call; worth a look when
  the member's declaration is a guess.
- Without `--asm-vs` the REVIEW line is printed (whether retail's call has the register written is not checked) and
  the exit stays 0. `--json` carries `call_review` (how, calls: callee and register arguments per IL call, helpers,
  review, note); a written directive file (`--write-directives`) gets each REVIEW line as a `# REVIEW (not an
  equivalent ...)` comment, replaced on the next run, so a replay of the file (`--directives`) is still REVIEW.

What is read, per build:

| build | arch | our call's register arguments | the call's callee in our code | registers reviewed |
| --- | --- | --- | --- | --- |
| 13.10.3052, 13.10.3077, 14.00, 15.00 | x86 | IL at dop2_PostLowerPreRegAllocGlobalOpts (`%+` dump: `s0=` names the callee) | the listing's call operand | ecx, edx |
| 17.00 | x64 | the same pass, extended dump (`%+` added, as il2c does) | the object's relocation at the call | rcx/xmm0, rdx/xmm1, r8/xmm2, r9/xmm3 by slot |

What to do with a REVIEW row: read retail's callee at that call (does its body read ecx / edx before writing it: a
method, a `__fastcall` with a second argument?) and its other callers (do they set the register?), then declare the
callee so in the source; or show the value is a dead temporary.

**Mount & Blade's rows** (2026-12-03; their 21 recorded rows, match/c2force/*.c2force, replayed with this c2force,
`--directives` and `--asm-vs` of retail's bytes on 13.10.3052, as c2force_chk invokes it): no REVIEW, every row ends
as before (18 MATCH, 3 STUCK on c2force's aligned score: 0x49b930, 0x4d9450, 0x52ba10). 12 call NOTEs in 9 rows
where stock cl leaves the same value at the call (`_rand` after `cdq; idiv ecx`, `operator delete` with ecx a member load, a
`lookup` with edx a loaded field), and 5 NOTEs for edx forced at a call to a `__thiscall` member: 0x46bc70
(`clear_flags`: `reg $S5 edx`, the static guard's word), 0x4db660 (`StrTable::lookup`), 0x4b71e0 (`Event::commit`:
edx the high word of `g_ticks[i]`), 0x41a6b0 (`vector::_Xlen`, `size`: a `scratch ... edx` line), 0x52ba10 (three
`MissionBlocker` members: edx `g_mission`). The first version of the rule (no consumption, 64-bit or `__thiscall`
test) flagged 7 rows REVIEW: edx through a vtable (`mov edx, [esi]; call [edx+8]`, 0x51ee80, 0x51a420), ecx pushed
as the stack argument (`lea ecx, _none$; push ecx`, 0x4db660, 0x4b71e0), edx:ecx a 64-bit difference on its way to
fild (`sub ecx, [esi+104]; sbb edx, [esi+108]`, 0x4b71e0), and edx at `__thiscall` members (the five above).

Tests: tests/probes/c2force_regarg.py, tests/data/c2force/regarg.c (x86): `acc` (`h()`) against `acc_r` (`hf(s)`, a
`__fastcall` taking s in ecx): `--derive reg` reaches bdiff 0 and is REVIEW (exit 7) on ecx (and on edx, where the
value s swapped with goes), the written file carries the `# REVIEW` comment and its replay exits 7; `two` (`hf(i)`)
against `two_r` (`hf2(i, s)`): REVIEW on edx (15.00 unrolls the loop and keeps one more instruction in two_r: STUCK,
the REVIEW line still printed); acc_r forced to its own registers is MATCH with no review; `walk` against `walk_r`:
stock cl leaves s in edx itself, a NOTE and MATCH; offline checks of callee_key, il_calls (thiscall, virtual,
fastcall pointer, cdecl, an `__int64` argument, x64 slots), call_writers, the consumption / 64-bit / `__thiscall`
rules and the x64 slot rule. tests/probes/c2force64.py (17.00): walk forced to walk_r's code is REVIEW on rdx, walk_r
against itself has none.

## Validation (M2, M4, scratch)

**Probes** (`tests/data/c2force/slots.c` + `slotdrv.c`, `sched.c` + `scheddrv.c`; `tests/probes/c2force.py`, 21
checks with M1's): identical on 15.00, 14.00, 13.10.3077 and 13.10.3052.

- slots: `apart` x (dead before `a` is live) into `a`'s slot applied, the parameter refused `param`, `zz`
  `missing`; `live` x (read after the call that fills it, so in every later call's points-at set) refused
  `overlap`, at a misaligned offset `align`, outside every slot `noslot`; `unsafe` x into a cdecl parameter's home
  (the parameter only a call argument: never shares) refused `overlap`; `gsbuf /GS` refused `gs`; `swap` two live
  locals swap slots (both applied as one layout), one alone refused `overlap`.
- schedule: `args` the `[p+4]` load before the `[p+8]` one applied; `mov eax,[eax]` before them refused not-ready
  (it overwrites the eax lex 2 reads); `stores` gx's store before gy's applied; the `*p` load before gx's store
  refused (memory edge: p may point at gx); region 3 not reached; a chain 4<6<2 PARTLY (x87 cases: "x87" below).
- scratch: `shl` the temp alive while ecx holds the shift count: `=ecx` refused `conflict`, `=ebx` applied; `args`
  the first load's temp into edx applied (cursor moved), the second into eax refused `busy`; a missing temp not
  reached.
- **Run-time equality**: every applied case above (`apart`, `swap`, `args`, `stores`, `shl` with ebx, `args` with
  edx) linked with its driver and run under wine prints what the unforced build prints, on all four builds.

**Real cases: which choices are the only difference?** Every Spore row of the lifter's static benchmark
(`work/lbench/spore/sb_nga_spore_o2_v2`, cl 15.00) that diffclass calls `schedule` (67), `frame` (4) or `regalloc`
(7), plus M1's 00700ff0: 79 rows, each with every kind derived from retail's code (`--asm-vs`, capstone of
SporeApp's bytes) and the forced object scored against retail's bytes by `lbench.score` (spore-decomp's CI rule: the
corpus mask, relocations masked). Batch: `work/scratch/c2force/spore2/batch.py` (all.jsonl, out/*.txt).

| class | rows | bytes MATCH when forced | the choices that were forced in the matches |
|---|---|---|---|
| schedule | 67 | **21** | order only 9; registers only 3; scratch only 2; order + registers 3; order + scratch 3; registers + scratch 1 |
| frame | 4 | **2** (00672b50 order, 00b51e80 scratch) | the other two differ in frame size and an extra store: not a slot choice |
| regalloc | 7 | **6** | registers 2 (00924bd0, 00fa5490, as M1); scratch 4 (006a2c50, 007c55d0, 007d1140, 0101b0f0: M1's "outside Color" rows) |
| 00700ff0 (M1) | 1 | 0 | the derived registers move other values (as M1 found); worse, 3 -> 55 |

So **29 of 79** reach a byte match with the forced choices (M1 alone: 3 of 10 regalloc rows). The matches:
0060c6d0 00672b50 006a2c50 007c55d0 007d1140 00924bd0 009577b0 009695d0 00a70df0 00b51e80 00bc54f0 00bfe450 00bff010
00c7cde0 00dd0180 00de6f20 00df9be0 00e00970 00e186d0 00e19590 00ec4980 00ec9250 00f962b0 00fa5490 00fe49e0 0101b0f0
01053240 0109b3e0 01204c60. No match needed a slot move: slot directives were derived for one row only (008389f0),
and of the frame rows the two left need a larger frame (a different object size or a store more), which a slot
move cannot give. Rows a register directive made worse (00957710 30 -> 103 bytes, 00700ff0, 00bc4630): a forced
register moves other values, and the derived registers do not iterate. `--write-directives FILE` writes the set it
used; `--directives FILE` reproduces the same forced object (00fe49e0: 3 scratch + 2 order lines, bdiff 0 both
ways): that file, the source and retail are all a CI check needs.

**Limits (M2, M4, scratch).** Slots: only moves into bytes the frame already has (no new colour, no frame-size
change: the colour form `slot VAR new` / `with OTHER` at colorElemental is not built; the order and width of whole
colours are `corder` / `cwidth`, "Colours" above); not in /GS-buffer functions.
Schedule: names are region / lex numbers of the current compile, derived afresh
from the original by `--asm-vs` (no address-in-the-original form in the file yet). Scratch: integer temps; the
funclet runs share the function's `#k` count. Derivation is one pass per kind (no second round on the forced
compile).

## x87 (ticket T35 M3): operand swaps, FPColor's stack choice, `order` on x87 nodes

Three knobs, each a choice c2 itself makes between correct alternatives, each checked by c2's own test where one
applies; the second, `fpreg`, also on 14.00 / 15.00, where it is Color's class 1 ((d) below). As everywhere here, a
forced build is an equivalent, never a match.

```sh
# (a) the K-th operand sort of prod the other way round (`symkeys.py sites` / `events` print K; --asm-vs derives it)
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func prod --force swap:5 --run tests/data/c2force/x87drv.c
# (b) 13.10: keep c on the x87 stack (it pops first; FPCheckColorability decides), or b in memory
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func nest3 --force fpreg:c=st --force fpreg:b=mem
# (c) an x87 faddp before an integer load in region 0
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func dot2 --force 'order:0:7<9'
# (d) 14.00 / 15.00: pop r first among the x87 webs (Color's class 1): it stays whole on the stack; a in memory
uv run tools/c2force.py --c2 15.00 tests/data/c2force/x87color.c --func rowk --force fpreg:r=st --run tests/data/c2force/x87colordrv.c
uv run tools/c2force.py --c2 15.00 tests/data/c2force/x87color.c --func press --force fpreg:a=mem
```

### (a) Operand swaps: `swap FUNC K`

**What it chooses [C].** OptLeftWeightTree merge-sorts the operand list of every commutative node by weight,
descending (x87.md rule 2, symkeys.md): for x87 the first operand is the one `fld` loads and the second the memory
operand of `fmul` / `fadd` (`fld [p+4]; fmul [q+8]` against `fld [q+8]; fmul [p+4]`). Its opcode switch (13.10.3052
table 10770140 indexed by op - 0x278) sends exactly OPADD, OPMUL, OPAND, OPOR, OPXOR, OPEQ and OPNE to the sort; the
weight is a heuristic over keys and shapes, so either order of two operands is one c2 makes for another source.
`swap FUNC K` puts the first two operands of FUNC's K-th sort (0-based, all OptFuncExpr passes, the order of
symkeys.py's `sort` events) the other way round. K is the sort's ordinal among all of the function's sorts of the whole
compile, as `symkeys.sort_ordinals` numbers the log's events (c2 finishes one function's sorts before it starts another's
in every compile looked at, so a counter that starts again with each function gives the same numbers). Pass 1's order is re-sorted in pass 2, so the swap that counts is
the pass-2 sort's. `symkeys.py sites`, `symkeys.py events` and opsites (`sites --asm-vs`) print every sort's K as
`swap` takes it (`K  311 pass 2 line ...`; `symkeys.sort_ordinals`, the numbering the derive uses): read K off the
row, never count rows (section "Mount & Blade F17" below).

**Where, per build [C].** After the sorted list is stored back (node+0x28) and before OptHashNode hashes the node from
it, so the node's own weight, the later passes and lowering see the swapped list as if the sort had made it. On 14.00
and 15.00 the path that skips the sort joins there, so a second hook on the sort path (`pre`, its `push comparator`)
marks a sort. Table key `force.swap`:

| build | `at` | node | `pre` | x87 type class |
|---|---|---|---|---|
| 13.10.3052 | 107712e9 (`jmp` after `call MscMergeSort; mov [edi+0x28], eax`) | edi | - | 0x4000 |
| 13.10.3077 | 1075eead (the same) | edi | - | 0x4000 |
| 14.00 | 10bb6637 (`call OptHashNode`) | ebp | 10bb6628 | 0x5000 |
| 15.00 | 51103977 (`call OptHashNode`) | ebx | 51103968 | 0x5000 |

**Legality.** Exact for two operands (one commutative IEEE operation; integer and/or/xor/add/imul alike). Refused:
`assoc` (an x87 node of three or more operands: 13.10 flattens `p->x + p->y + p->z` into one OPADD and sorts it,
`fld z; fadd y; fadd x`; another order is another rounding, so it is not an equivalent; it is a source lever,
symkeys.md section 3), `single` (one operand). An integer chain of three or more operands (an address `base + index + d`, which c2 flattens into one OPADD) is swapped with the two operands' weights (+0x10) exchanged too, so the list stays sorted by weight: c2's later passes rely on it, and without the exchange M&B CharSheet::load_troop 0x5094a0's `[esi+eax+0xa4]` became `[eax+esi]` (wrong code; 2026-12-04). Log: `# c2force N applied FUNC swap K op OP n N w W1 W2 [x87]`,
`# c2force sort FUNC K op OP` for every sort of a function with swap lines.

**Derive (kind `swap`, first: everything else is derived on the swap-forced compile).** opsites.analyse (symkeys.md
section 13: a value graph over both listings pairs every commutative instruction by its operand values) gives the
pass-2 sorts whose order the original shows the other way round (`swap`); each becomes `swap FUNC K` by its ordinal.
An address chain whose third operand is a constant (`[base + index + d]`) is read like a two-operand add (opsites' address folding: the base is the first sorted operand); before 2026-12-04 opsites paired our final IL with our listing by mnemonic alone, so in a run of `mov`s an address could pair with the wrong instruction and every such site read as `n-ary` (M&B 0x5094a0, 0x49e9c0: base/index order); the pairing now also compares the destination register. Sorts opsites cannot read (`hidden`: an operand held on the x87 stack from before the block; `n-ary`; `memory`) are
not derived.

**Not built: fsub / fdiv / fcom reversed forms.** OPSUB, OPDIV and OPCMP are not sorted (the switch above sends
them to the no-sort case), for two memory leaves lowering always loads the first operand (`fld a; fsub b`), and the
order of two float subtrees is OptRebuildTuples', which reorders only non-float nodes (symkeys.md 11.7, 13.00.9044).
So `fld b; fsubr a` for `a - b` is another IL shape, not a pick among c2's own alternatives at a point found so far;
the decision point (the float exception in OptRebuildTuples, or the load choice in lowerflt) is not located on
13.10 / 14.00 / 15.00. Demand: none of the M&B batch's 138 forced diffs pairs fsub with fsubr, fdiv with fdivr or
reverses a compare (counted over `work/c2force/out` of mountandblade-decomp).

### (b) FPColor's stack-or-memory choice on 13.10: `fpreg FUNC VAR[#k] st|mem`

**What there is to choose [C].** On 13.10 FPColor decides which x87 webs stay on the stack (x87.md section 11): it
pops webs from a list ordered by prio (+0xc) then defOrd (+0x44), FPSpillWorthless first drops every web with
benefit (+0x40) <= 0 to memory, and a popped web is coloured only if FPCheckColorability says its lifetime nests
with the webs already there (and FPUpdateRegisterPressure's 8-deep count holds). A coloured web gets the marker
`&RegSym[0x1f]`, not a slot number: its stack position follows from the instruction order. So there is no `ST(i)`
to pick; the choices are the list order and the worthless drop, both heuristics, and the directive's third field is
`st` or `mem`.

**Where [C].** FPAddToPriorityList's insertion of one web (edi), before its prio is compared: 3052 1071195a, 3077
10711967 (table key `force.fpreg`). It runs for the first list and for every round's split pieces, so a directive
applies to every web named VAR (a `regs` row name), its pieces included.

- `st`: prio 0x7fffff00 (less the line's place among the fpreg lines: several pop in file order) and benefit >= 1, so
  VAR is the next web c2's own FPCheckColorability and FPUpdateRegisterPressure test. Reported `applied` when every
  piece ends on the stack, `PARTLY` when c2 still split it (FPInitialRegPressure at a call; a lifetime that does not
  nest with the webs coloured before it), `REFUSED` when no piece is coloured.
- `mem`: benefit 0, so FPSpillWorthless itself drops VAR to memory: always correct, every x87 value has a home.

Probes: `nest3` (tieorder.c tf_blk's shape: a, b, c; then a+b, b+c, c+a): c, split where b ends, popped first is
kept and the code is 2 instructions shorter; `b mem` leaves b in memory; `across`: x lives across an external call,
`x st` PARTLY (split at the call by FPInitialRegPressure whatever its priority; its pieces on the stack).

**Aggregate fields: `fpreg FUNC t+4 st`.** A struct local whose fields c2 keeps apart (`vector4 t; t.y = d.y *
len; ...`) has no regs row of its own: each field is a member SYM of t's equivalence class (il_sym.md 5.3: SSR 0, base
+0x08, offset in the base +0x24), so its x87 web's regs name is `local<key>` (M&B 0x439d60: `local22`, `local19`,
`local21` for t.x, t.y, t.z), which no source edit can name and which moves with any edit. VAR may now be the field
as `BASE+OFF` (the base's name, the member's byte offset in it): the DLL compares it with the web's field name as well
as its regs name (fgrfield), and `regs` reads the same name from FPColor's list insert (hooks.regs_fp event 5 logs the
base SYM's name and both offsets; `Func::fields` in regs.rs, `fn["_fields"]`: 0x439d60 `{local19: t+4, local21: t+8, local22:
t+0}`). The fpreg derive emits that name for a field's web (`#   fpreg FUNC t+4 st`), and the report reads it back.
The field is named by offset, not member name: c2 has no member names.

**Derive (kind `fpreg`, last).** The original's stack code has no names, so this is a search: each x87 web c2 left
off the stack (temps and constants aside) is tried as `st` on top of everything derived before it, at most 12, one
forced compile each, kept when bdiff (then rdiff) improves. On 14.00 / 15.00 the same search at Color's class 1
((d) below).

### (c) `order` on x87 nodes

The DAG already holds every true, anti, output and memory dependence, and x87 instructions read and write ST(0),
so most pairs of x87 nodes are ordered by edges (`not-ready`). What it does not hold, and the scheduler does, are two
x87 rules, now checked at the pick instead of refusing every x87 node:

- **The FP stack order** (`x87-order`): an x87 X is forced only when no x87 node of lower lex is unissued. Two x87
  nodes that only read ST(0) have no edge on 13.10 (`fst a; fst b` in `store3`; 14.00 / 15.00 order them), but c2 issues x87 instructions in IL order
  (x87.md rule 15), and the order is the stack's.
- **SchmdBadForFPSch** (`fpsch`): under _Speed, right after an fxch, an integer node waits while an x87 node is ready.
  The DLL calls c2's own function for X with the arguments SchSelectInstrs gives it. On 14.00 and 15.00 only its
  `_preSched` branch is left (never set: it returns 0); on 13.10 the fxch test is live.

An applied pick whose unit differs from c2's pick's (an x87 X for an integer B or the reverse) gets X's unit and
that unit's busy figure in the registers SchSelectInstrs computed them in for B, so the cycle bookkeeping is X's.
Table key `force.sched` (`bad`, `badkind` 1 = 13.10's ecx / edx / eax / push convention, 0 = edi, `speed`, `last`,
`unitloc`, `busy`, `busyloc`, `busyloc2`):

| build | SchmdBadForFPSch | _Speed | unit | busy table | busy held in |
|---|---|---|---|---|---|
| 13.10.3052 | 10788641 (ecx = SchSelectInstrs' argument, edx = [108a8044], eax = ready head, push node) | 108a9204 | ebp | 108a7d8c | ebx |
| 13.10.3077 | 107b517f (the same; edx = [108a8048]) | 108a9208 | ebp | 108a7d90 | ebx |
| 14.00 | 10c60150 (edi = node) | 10d0d71c | esi | 10d0f810 | ebx |
| 15.00 | 51237940 (edi = node) | 51253d10 | esi | 5125585c | ebx, [ebp-0xc] |

`--hookchk` also checks the swap point (`call MscMergeSort; mov [node+0x28], eax` before it, `pre` a `push; call`),
the fpreg point (the prio compare within 3 instructions) and, before the pick, the `call` of SchmdBadForFPSch and a
read of the busy table.

### (d) 14.00 / 15.00: `fpreg FUNC VAR[#k] st|mem` at Color's class 1

**What there is to choose [C].** On 14.00 and 15.00 x87 values are not FPColor's: they are webs of Color's class 1
(GF0..GF7), coloured by the integer loop and mapped onto the stack after Color by X87MapGFxToSTx (x87.md sections 2,
10, 12). Which webs stay on the stack is decided by Color's own steps for that class:

- the **benefit** (+0x40): SpillObvious spills a one-reference web, the pop sends a benefit <= 0 to SpillOrDefer
  (deferred, then spilled or cut into one-block pieces that are spilled);
- the **pop order** (prio +0xc descending, then defOrd): `ChoosePhysReg`'s weights are all 0 for class 1, so the GF
  number is the first free one and carries no choice (it only orders airlock pops, x87.md rule 11); what decides is
  *when* a web is popped: each colouring takes a GF number from its neighbours' sets, and InsertSplitPoints' counter
  (K = `_MaxPhysRegs[1]` = 8: coloured values live plus temporaries) cuts a still-uncoloured web around every
  instruction where a colouring made the count reach K (RemoveSplitGlobregs then takes it off the list before its
  pop; its pieces come back re-costed). A web that crosses a call killing GF0..GF7 has an empty set and is split by
  OrderGlobregs before any pop.

Both are heuristics' outputs, the same two as FPColor's on 13.10, so the directive is the same: `st` makes the web
the next one popped, `mem` sends it to memory. The colouring order needs no second spelling: several `st` lines pop
in file order, ahead of every web without a line, which keeps c2's order behind them (`corder` is the frame's colour
order, not Color's). Not forced: the GF number (no weight chooses it), the split points themselves (`csplit` /
`cjoin` are frame elements), and a call's kill set (a callee's body decides it, x87.md 12.2: a source lever).

**Where, per build [C].** The spill point, SpillObvious' look at one web (`mov edx, [gr+0x24]; cmp edx, 2`): it runs
right after Spillcosts gave the web its prio and benefit and before OrderGlobregs (the first pass) or
InsertNewGlobregs (every split round's pieces) inserts it, so the list, the pop, SpillOrDefer and every later step
see the forced values as if Spillcosts had made them. SpillObvious sees every class; only class 1 answers, read from
Color's frame at the point (both builds call SpillObvious from Color only, at two sites):

| build | `at` (= `force.spill`) | web | class | why |
|---|---|---|---|---|
| 14.00 | 10b115b2 (SpillObvious 10b11560) | eax | `s3` | the ebx SpillObvious pushed first; Color holds the class counter in ebx (`push ebx` to Spillcosts, `[ebx*4+_NewGlobregs]` before both calls 10b0d164, 10b0d2ba) |
| 15.00 | 51063b42 (SpillObvious 51063af0) | eax | `ebp-4`, base 512582c8 | its saved ebx; Color holds `lea ebx, [esi*4+_NewGlobregs]` (5105fa76) and reads `[ebx]` before both calls (5105fab0, 5105fc05): class = (ebx - 512582c8) / 4 (+ c2's load delta) |

Table key `force.fpreg` with `cls` (and `clsbase`): FORCE14 in c2trace.py, tools/c2builds/15.00.30729.1.json. The
DLL attaches fpreg to the spill point's hook (one trampoline; fpreg first, then spill); the cfg line is `ffp <hook>
<web> <cls> <clsbase>`. `--hookchk` checks that `at` is the spill point inside SpillObvious, that `cls` is where its
prologue saved ebx (a walk of the pushes, `mov ebp, esp`, `sub esp`), and that every call of SpillObvious in .text
has ebx as the class (14.00: `[ebx*4 + ...]` within the 8 instructions before) or as &table[class] (15.00: a read
of `[ebx]` there and `lea ebx, [r*4 + clsbase]` in the caller).

- `st`: prio 0x7fffff00 less the line's place among the fpreg lines, benefit >= 1 (as on 13.10). The web is popped
  first in its pass; everything after is Color's: OrderGlobregs still splits it at a call that kills the stack (each
  piece is named VAR and popped first in its round), BetterToDefer may still fold it, SpillObvious still spills a
  one-reference web whose def is not an enterload, and InsertSplitPoints still cuts it where the temporaries alone
  reach K. Reported `applied` when every piece of VAR ends with a GF register (on the stack), `PARTLY` when some
  piece is `spill/defer`, `REFUSED` when none has a GF register.
- `mem`: benefit -0x1000000 (spill's: on 14.00 / 15.00 a benefit of 0 is still coloured in one block with three
  references, regalloc.md 3.6.1). Always correct: every x87 value has a home. `fpreg VAR mem` is `spill VAR` for an
  x87 web (the spill point does not look at the class: `spill` reached x87 webs before; fpreg names only them).

Log: `# c2force N applied FUNC fpreg VAR gr G web W prio P benefit B -> st|mem #k color`. `#k`: the k-th regs row of
VAR with a class-1 row, translated to the k-th SpillObvious look at a class-1 web of that name (spill_ordinals of the
x87 rows). A web cut before its pop has no row (only its pieces have), so `VAR#k` names pieces; plain VAR reaches the
web itself. The report marks a row whose web was costed in a later pass (a piece) `GF4 (a piece of pass 3)`.

**Derive (kind `fpreg`, last).** The 13.10 search (each candidate tried alone on top of every line derived before
it, at most 12 `st` and 12 `mem`, kept when bdiff then rdiff improves), with the candidates of class 1: `st` for a
value with a `spill/defer` row *or* a row that is a piece (its first web was cut before its pop, so only its pieces
are on the stack; the 13.10 rule "left off the stack" missed them all), `mem` for a whole web on the stack;
temporaries and constants left out of `st` as on 13.10.

**Probes** (tests/data/c2force/x87color.c, x87colordrv.c; tests/probes/c2force_x87.py, 8 checks, the same results on
14.00 and 15.00):

- `press`: seven values live across a statement that needs three temporaries (`(p8-p9)/(p10-p11)*((p12-p13)/(p14-
  p15))`): f and g, coloured last (equal prio, the smallest defOrd), are cut there (stored after their def, `fld
  _g$` after the statement). `g st`: g is popped first and stays whole (a pass-1 GF register; e is cut in its place);
  `a mem`: every piece of a in memory; `zz` not reached; runs equal.
- `across`: x crosses an external call: `x st` applied, but its two pieces are c2's split at the call (unchanged code);
  `x mem` every piece in memory; runs equal.
- `rowk`, the shape of Spore's SP::RotateSH row (x87.md 10.1): four coefficients cross the call, so the second pass
  is costed at P + 4 and their row pieces (cost 6, prio 84) outrank r (cost 8, prio 80, three uses, never split): r
  is cut by InsertSplitPoints when the stack fills and read from memory. `r st` pops it first: r stays whole, a row
  value is cut instead (bdiff 60 from the unforced code), run equal; `k1#2 mem` (k1's piece after the call) applied,
  `k1#9` not reached. `rasim check --predict` on the forced snapshot (`r st`, `k1#2 mem`): calls, blocks and every
  x87 instruction predicted (the forced Color result feeds the same mapper model).
- derive: the forced rowk as the original, `--derive fpreg`: the search (st: k1 k2 k3 k4 r a c and the pieces) keeps
  `r st`, bdiff 0; the default derive (every kind) also ends MATCH. The forced press (`a mem`) as the original: `a
  mem`, bdiff 0.
- `--hookchk` ok on 14.00 and 15.00 with the fpreg point (and 13.10.3077, 13.10.3052, 17.00 unchanged).

**Spore SP::RotateSH.** x87.md 10.1 found no source that gives retail's row 1 (R6[0][0]'s row web coloured ahead of
the two-reference pieces of the float temporaries and the `dq` values). The directive is that order: `fpreg FUNC
NAME st`, NAME the regs name of R6[0][0]'s row-1 web (`#k` for that row's web of the name), asks the oracle question
"is the colouring order the only difference in band 7?". Not run here (the Spore draft is not in this repository);
rowk is its shape.

### Validation (T35 M3)

**Probes** (`tests/data/c2force/x87.c`, `x87drv.c`; `tests/probes/c2force.py`, 9 checks, 6 on 14.00 / 15.00):
`prod` swap of the pass-2 OPMUL applied (`fld [q+8]; fmul [p+4]`), a missing sort not reached, run equal; `sum3`
refused assoc on 13.10 (14.00 and 15.00 keep the chain as pairs, through the float-to-double conversions: the outer
add swapped, run equal); the derive path (the forced prod as the original: `swap _prod 5`, bdiff 0); sched.c `fp` 4<2 applied
(it was refused `x87`); `dot2` the faddp before an integer load applied, run equal, an integer load before an fmul
not-ready; `store3` refused x87-order on 13.10 (14.00 and 15.00: not-ready, their DAG orders the two fst); 13.10 only: `nest3` c st applied, b mem applied, zz not reached, runs equal;
the fpreg search finds `c st` against the forced nest3 (bdiff 0); `across` x st PARTLY. x87drv.c prints every
result with `%.17g`. The probe file: 36 / 36 on 13.10.3052 and 13.10.3077, 33 / 33 on 15.00 and 14.00 (the 13.10 fpreg
group skipped there; 14.00 / 15.00's fpreg checks are tests/probes/c2force_x87.py, (d) above).

**Real cases (Mount & Blade, cl 13.10.3052).** The near-miss rows of the M&B c2force batch (`work/c2force` of
mountandblade-decomp) with an x87 refusal, plus 0x43bdb0 and 0x49ebd0, on today's M&B sources; every kind derived from
the original's bytes (`--asm-vs`), scored by c2force's aligned bdiff; "before" is this branch's base commit (x87
nodes refused), "order" the first commit of M3 (x87 nodes forced), "all" with `swap` and `fpreg` derived too:

| VA | unforced | before | order | all | what moved |
|---|---|---|---|---|---|
| 0x433e40 | 4 | 4 | **0** | **0** | the `fmul [ebx+0x10]` past an integer load (one x87 pick); run_all MATCH as an equivalent |
| 0x4e85d0 | 12 | 8 | **0** | **0** | x87 order; run_all MATCH as an equivalent |
| 0x43bdb0 | 17 | 9 | 2 | 2 | region 5's chain 30<16<..<18 applied. Control case: the 2 left are the original's dead `fst [esp+0x3c]` that our cl drops (771 against 770 instructions); its cycle is why the original's fstp is ready before `push 0x3f333333`, so the forced order reproduces a consequence of that instruction, not a scheduling choice of the original's source |
| 0x49ebd0 | 17 | 17 | 17 | **7** | one swap (line 9, an x87 OPADD of a member load and an inlined rotation's temporary) |
| 0x4b71e0 | 25 | 12 | 8 | 8 | x87 order |
| 0x4dc350 | 14 | 10 | 4 | 4 | x87 order |
| 0x463a80 | 58 | 75 | 74 | 56 | `fpreg a st` (PARTLY: split at a call) |
| 0x439d60, 0x47c6b0 | 16, 13 | 16, 13 | 12, 9 | 12, 9 | x87 order |
| 0x43cb30, 0x463610, 0x438360, 0x43df60, 0x4832b0 | 42, 33, 42, 42, 60 | 40, 33, 42, 42, 60 | 35, 31, 38, 40, 57 | 35, 31, 38, 40, 57 | x87 order, the rest not-ready (memory edges) or other causes (0x43cb30's "all": swap derives nothing, fpreg not run; its batch compile was killed, see below) |
| 0x43f560 | 24 | 24 | 24 | 24 | nothing x87 left to force |

No `x87-order` or `fpsch` refusal came up in these rows; swaps: 1 derived (0x49ebd0), the other rows' commutative x87
sorts read `same`, `fixed`, `hidden` or `gone` by opsites; fpreg: 1 kept (0x463a80) of 44 candidates (at most 12 tried per row). The
swap derive traces every function of the unit (opsites' bundle): on M&B's agent_logic.cpp a 256 MB log, and in
the three-way batch that compile was killed (rc -15); such a killed compile was cached and replayed as an empty
trace, which c2trace no longer does (a compile with rc < 0 is not cached).

## Slot pairs, spill, pad (Mount & Blade requests, 2026-11-29)

Three directives asked for by the M&B session (cl 13.10.3052). The rule is the same as everywhere here: a directive
picks among alternatives c2 itself treats as correct, checked by c2's own test, and is refused otherwise; a forced
build is an equivalent, never a match. `pad` is the exception that proves it: it is not a choice of c2's, so it is
built as a test only and can never count as an equivalent.

```sh
# a and b (live at the same time) trade slots: the two slot lines, checked as one layout
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/slots.c --func swap --force sswap:a,b --run tests/data/c2force/slotdrv.c
# keep p in memory (every use reads its home) instead of a callee-saved register
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/spill.c --func walk --force spill:p --run tests/data/c2force/spilldrv.c
# TEST ONLY: 4 more bytes below offset -8 (exit status 3, never an equivalent)
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/colours.c --func three --force pad:-8=4
```

### Slot pairs: `sswap FUNC A B`, and the pair derive

The slot directives of one function were already a target layout checked as a whole (section "Slots": every move is
checked against every other element at its final offset, so two live elements can trade slots; probe `swap`).
`sswap FUNC A B` (`--force sswap:A,B`) is the pair written as one line: it expands to `slot FUNC A <B's offset>` and
`slot FUNC B <A's offset>`, read off the layout the colour lines give (the unforced one without them), and the DLL
checks the two as one layout; the report shows the two slot lines. Element names as for `slot`.

**Derive.** When the derived slot lines are compiled alone and a line is refused `overlap` by an element X that has
no line of its own and sits exactly at the wanted offset, the partner line `slot FUNC X <VAR's offset>` (X into the
slot VAR leaves) is added and the pair compiled again; it is kept when the partner applies (printed as `(pair: ...)`),
and drop_worse then judges the lines like any derived slot line. A partner that is refused too is printed as `no pair`.

**Real cases (M&B, cl 13.10.3052; aligned bdiff / rdiff of c2force_derive's round 1, the base commit against
this one).** 0x4b3ce0 Party::plan_order on its source before the slotwant levers (M&B ea802261^): slot derives
`h -40` and `p -32`; h is refused overlap (p), p overlap (`to` at -32: p and to are live at the same time in our
compile). The pair derive adds `slot to -40` (to into the slot p leaves; to and h already shared a colour) and the
three apply as one layout: **22 / 18 -> 14 / 9**. On today's source (levers applied) every slot is the original's:
21 / 11 both. 0x4caa40: the refused lines are `noslot` or blocked by elements that have lines of their own: no pair,
18 / 8 both. (A first version matched partners by full listing name and paired `_po$104354` although `_po$` had a
line: legal moves, 18 -> 13, but not the derived layout; partners are matched by name stem.)

### Spill: `spill FUNC VAR`

**What there is to choose [C].** Color gives a web no register when its benefit (GLOBREG +0x40, Spillcosts' weighted
savings) is not positive (regalloc.md 3.5, 3.6): SpillObvious spills a web of fewer than 2 references at once (`nrefs
< 2` and benefit <= 0), and the pop sends any other one to SpillOrDefer, which defers it once (InsertByBenefit), then
spills it (`Spill`: every reference reads the home) when it lives in one block or has no enterload (`nEnter` +0x34 ==
0), or cuts it into one-block pieces (ForceSingleBlockLives / ForceNoAirlocks), which come back through Spillcosts
and SpillObvious as new webs. Whether a value is worth a register is a heuristic; keeping it in memory is always
correct (every spilled web has its home), and the outcome is one c2 reaches by itself for any web with a
non-positive benefit. So `spill FUNC VAR` sets the benefit of every web named VAR (a `regs` row name; its pieces too)
as SpillObvious looks at it, right after Spillcosts computed it, to -0x1000000: below any load cost, so RestrictToReg's
pin test (load cost + benefit > 0) fails as well, and every later step is c2's own. Nothing is refused (there is no
illegal spill); the report reads every piece's fate from the forced compile's `regs` rows: `applied` when none
kept a register, `PARTLY` (with the piece's register) otherwise, `not reached` when no web of that name went through
SpillObvious (x87 values on 13.10 go through FPColor: `fpreg VAR mem`). A `reg` line for the same value is never
reached. Log: `# c2force N spill FUNC VAR gr G web W nrefs R benefit B -> -16777216`.

**Where, per build [C].** SpillObvious' look at one web, `mov edx, [gr+0x24]; cmp edx, 2` (nrefs) with gr in eax,
after Spillcosts and before the nrefs test (regs' `so` event sits there too; the DLL then forces first and logs
second). Table key `force.spill`; `--hookchk` checks the two instructions.

| build | `at` |
|---|---|
| 13.10.3052 | 10784210 |
| 13.10.3077 | 10782b10 |
| 14.00 | 10b115b2 |
| 15.00 | 51063b42 |

**Is there one clean point? [C].** Yes, and it is the benefit, not a register pick: ChoosePhysReg never sees a
spilled web, and every path to memory (SpillObvious, SpillOrDefer's spill or cut) is keyed on the benefit Spillcosts
leaves. It is FPColor's worthless drop (`fpreg mem`) for integer and XMM webs. What it does not give is a *partial*
spill: a value the original keeps in a register in one stretch and in memory in another is a split (InsertSplitPoints,
register pressure, regalloc.md 3.6.5), which this directive does not choose.

**Derive (kind `spill`, last, a search).** Votes over regmap's alignment: where we have VAR's register as a whole
operand and the original a stack slot in the same position (`mov ecx, edi` against `mov ecx, [esp+0x10]`), or as an
address base where the original's base register was just reloaded from a stack slot (followed through register
copies, 6 instructions back), the original keeps VAR in memory there. Each coloured value with more memory than
register votes is tried, most votes first, at most 6, on top of every other derived kind, one forced compile each,
and kept when bdiff (then rdiff) improves.

**Real case (M&B 0x4b4800 GameData::party_value).** The original has `this` in edi in the entry block and stores it
(`mov [esp+0x10], edi`), reloading it later: a split with a spilled tail, not a whole spill, so the vote search finds
no candidate (the entry stretch votes for the register). By hand: `spill this` applies (our compile already has two
webs for it, in ecx); on top of the 16 derived lines it adds the store to its home but the score stays (53 / 21 ->
53 / 24); as the first line of a second round (`--directives` with it, `--derive reg,slot,scratch,order`) the rest is
derived on the spilled compile: **53 / 21 -> 43 / 20** (run_all DIFF 207 -> 127 bytes). Not a match; the split
itself is the next question.

### `pad FUNC OFF N`: TEST ONLY, never an equivalent

`pad FUNC OFF N` (`--force pad:OFF=N`) puts a hole of N bytes no element uses right below frame offset OFF (listing
coordinates) and moves everything below it N bytes further down, to test a reading such as "the original has two
bytes nothing names below sel" in one compile. **A hole is not one of c2's choices**, so:

- an applied pad counts as `test-only pad`, never as `applied` (a check that wants every directive applied, M&B's
  c2force_chk, fails on it), and prints `TEST ONLY ... (a hole: never an equivalent)`;
- the oracle line is replaced by `PAD (TEST ONLY): ... NOT an equivalent and NOT a match, whatever its bytes`, also
  when the forced bdiff is 0; `--minimize` does not run;
- c2force exits with status 3.

**How.** At the colour point (section "Colours"), after corder / cwidth: the colour that holds the hole is made N
bytes larger (+8), so allotemp gives it N more bytes. In an ESP frame a colour's members sit at its base, so the
grown colour is the one wholly below OFF with the highest top (the hole at its top); in an EBP frame members sit at
the top, so it is the colour at or above OFF with the lowest base (the hole at its bottom). The OFF is resolved on
the layout the other colour lines give; none there: refused `noboundary`. Refused in the DLL: param, gs, bad (N
outside 1..256), x64. Probe `three`: `pad -8 4` moves b -12 -> -16 (ESP), a -12 -> -16 (EBP), runs equal.

### Validation

Probes (`tests/probes/c2force.py`, 6 new checks): `sswap a,b` on slots.c `swap` (both lines applied, run equal);
spill.c `walk` (`spill p`: p from a callee-saved register to its home, `zz` not reached, run equal), `span` (`lo`,
`hi` in one loop, run equal), the derive (the forced walk as the original: the search finds `spill p`, bdiff 0);
colours.c `three` `pad -8 4` in an ESP and an EBP frame (exit 3, counted `test-only pad`, the PAD note, run equal)
and `pad -200 4` refused noboundary. The probe file: 59 checks ok on 13.10.3052 and 13.10.3077, 56 on 15.00 and
14.00 (fpreg's 3 skipped), none failing; with the chain closure and PARTLY trimming probes (sched.c `args`, "Deriving
from the original"), 61 and 58. `--hookchk`: all five builds ok (the spill point on the four x86 ones).

### The colour sort below T = 128 (13.10) [C]

13.10.3052 ColorStackElements, 1079d43c: `cmp T, 0x80; jg sort`, else the /GS cookie test (module +0x1ea & 1 and
FUNC+0x50), else the colours keep creation order (slots.md rule 7, frame.md 4.7; 3077 the same). So "no sort when
T <= 128" is real and it is a decision point, but not a new one: it chooses between two orders of whole colours, and
`corder` already puts colours in any order at the point right after it. T is c2's running total (rounded growth
counts: frame.md 4.6), so a frame of the same size can sort in one compile and not in another.

**M&B 0x4caa40 PolyMesh::combine.** Its colours in creation order (the slot trace's colouring, before the sort):
po, pk, twice, ek, eo, sel, count, i (tv2932), p, ... : exactly the corder chain derived from the original's offsets.
So the original's frame is the unsorted one (its T <= 128; ours 132), and "creation order, no sort" is the
explanation of the colour order, which the derived corder already reproduces. It does not explain the 2 bytes: with
the corder the five flags sit 2 bytes above the original's. `pad FUNC -112 2` (below sel) on top of the derived corder
and order lines: **aligned 18 / 8 -> 4 / 1** (run_all DIFF 17 -> 3 bytes; exit 3, test only), so the reading "two
bytes nothing of ours names, below sel" fits. What they are is a source question: an element the original has and
ours does not (a 2-byte or two 1-byte locals), with the original's T still <= 128, so ours counts at least 4 bytes
of T the original does not.

## Frame elements: `csplit FUNC VAR`, `cjoin FUNC A B` (Mount & Blade request 6, 2026-11-30)

```sh
# d (live with none of the others) gets a colour of its own: one 4-byte frame element more (frame 8 -> 12)
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/colours.c --func three2 --force csplit:d --run tests/data/c2force/colourdrv.c
# d shares c's colour instead of the newer one colorElemental gave it
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/colours.c --func three2 --force cjoin:d,c
```

**What there is to choose [C].** A frame element's colour is colorElemental's choice (frame.md 4.6): visiting the
elements in the packer's order, it puts each into the *newest* colour whose size test (`E.size <= 2 x c.size`) and
conflict test (E in the colour's interference set, or LiveOnDef[E] meeting its members) pass, else opens a new
colour. Any colouring without two conflicting members in one colour is a correct frame, and both alternatives are
outcomes colorElemental itself produces for some visiting order: an element in a colour of its own (every colour
refused it), or in an older compatible colour (the newer ones refused it). So:

- `csplit FUNC VAR` (`--force csplit:VAR`): VAR opens a colour of its own: one frame element more (VAR's size; T
  grows by align4 of it), the "+4" of a row whose original keeps apart two elements that share in ours;
- `cjoin FUNC A B` (`--force cjoin:A,B`): the later of A and B to be coloured joins the other's colour, when that
  colour's own size and conflict tests pass: one element fewer, where the original shares.

Names as for `slot` (listing name, stem, `@IDX`). These choose among the elements c2 made. An element the packer
never got (a temp of another IL, the slot of a store c2 deleted, an extra spill) cannot be added by a directive: that
is `pad` (test only) or a source question, and a `cjoin` refused `conflict` / `size` says the original's liveness or
sizes differ from ours.

**Where, per build, and why [C].** colorElemental's entry, just after its first instructions (where the slots probe
has its own hook): the element's SYM is the first stack argument, the colours and their count are the fslot globals,
and the parameter-colour count (the loop's lower bound) is the third argument on 13.10 (in ecx by then) and
`_numOfParameters` on 14.00 (in eax by then) and 15.00 (the global). The DLL makes every local colour but the target
look too small for the element (its size, +8, set to 0 for the call), so c2's own loop refuses them by its own size
test; the target (cjoin) takes the element, or none does and colorElemental opens the new colour (csplit), with its
own bookkeeping (members, interference set, uses, T += align4(size), alignment, GS level). colorElemental's return
address is sent through the tracer's exit stubs, where the sizes are put back (the target's as colorElemental left
it) and the outcome is logged. Everything after is c2's own on the new colouring: T and the 128 test (frame.md 4.7: a
split can push T over 128 and sort the frame, a join can take it below), the parameter-home undo at T >= 112 (which
re-runs colorElemental, and the directive with it), TryEbpAdjust, the offsets, and the `corder` / `cwidth` / `slot`
points after it. Table key `force.slot.elem` (`at`, `sym`, `ret`, `npar`; 14.00: FORCE14 in c2trace.py):

| build | `at` | displaced | `npar` |
|---|---|---|---|
| 13.10.3052 | 1079dacb | `mov eax, [esp+8]; push ebx` | ecx (the third argument) |
| 13.10.3077 | 1079142b | the same | ecx |
| 14.00 | 10beb766 | `push ebx; mov ebx, [esp+0xc]` | eax (`_numOfParameters` 10d0faa8) |
| 15.00 | 5113a145 | `push ecx; mov ecx, [_numOfParameters]` | g51255af4 |

`--hookchk` checks each (whole instructions, the colour count read within 8 instructions, no branch into the
displaced bytes): ok on all four. Not ported to 17.00 (x64 StackPack colours its elements in another function).

**Legality, checked when the element is coloured [C].**

| reason | check |
|---|---|
| `ambiguous` / `missing` | several elements match a name (give `@IDX`) / cjoin: no element of the partner's name; a directive whose names match no element colorElemental colours is `not reached` |
| `param` | cjoin: the partner is in a parameter's colour (homes are offered before colorElemental, frame.md 4.5) |
| `gs` | the function has a /GS cookie (the buffers' colours stay as the sort puts them next to it) |
| `size` | cjoin: the element is more than twice the partner colour's size (colorElemental's own size test) |
| `conflict` | cjoin: the element is in the partner colour's interference set, or its LiveOnDef meets the colour's members (colorElemental's own test) |

`same`: csplit of an element no colour takes anyway (the first coloured, say); cjoin when colorElemental picks that
colour itself. Log lines: `# c2force N applied FUNC csplit VAR elem E colour C -> C' (new)`, `... applied FUNC cjoin
VAR elem E colour C -> C'`, `... refused FUNC cjoin VAR elem E colour C (PARTNER): why`. They come with the
colour lines (kind `colour`; the report's `csplit` / `cjoin` lines).

**Derive (kind `colour`, a search).** From the original's offset per element (the slot derive's map, well-voted
members only): in one of our colours whose members the original has at more than one offset, the group of the
colour's first member (element numbers are the visiting order) stays and the first member of each other group is a
`csplit` candidate (the rest of its group then finds that newer colour by itself); two of our colours whose members
the original has at one offset are a `cjoin` candidate. Each is tried on top of the other derived colour lines, one
forced compile each (at most 6), and kept when the forced code comes closer (`# colour membership search: ...`,
`not kept: ...`); the slot lines are then derived on that compile.

**Probes** (colours.c `three2` + colourdrv.c, 3 checks; 13.10.3052, 13.10.3077, 14.00, 15.00 all pass): `csplit d`
applied (frame 8 -> 12: a, b, c move 4 down), run equal; `cjoin b a` refused conflict; `csplit zz` not reached;
`cjoin d c` applied (d leaves b's newer colour for c's), `csplit c` same (the first element coloured), run equal; the
forced `csplit d` listing as the original: the search finds `csplit _three2 _d$N`, bdiff 0.

**M&B rows (request 6): which are an element c2 made but coloured differently?** `c2trace.py slots --orig` and the
derive (`--derive slot,colour`, with the membership search) on the slice sources, 13.10.3052, 2026-11-30:

| row | frame ours / orig | reading |
|---|---|---|
| 0x4b7e50 Mission::update_hud_text | 184 / 180 (T=184, 9 colours) | not membership. The original has `_t$` (16 bytes) and `_ct$` (4) at one offset: the search's `cjoin _t$ _ct$` changes nothing (c2's size test refuses it: ct is coloured first and 16 > 2 x 4), so the original's ct colour is at least 8 bytes wide or holds other elements. The row's "both strings in one colour" is true of ours already (`_str$67739`, `_str$67744`, `_tmp$67722` share colour 7); `csplit _tmp$` (the table's tenth colour) applies and grows ours by 16 to 200, the wrong way. bdiff 118 either way |
| 0x4532f0 Agent::shield_hit | 0x58 / 0x54 | not membership. The original puts `var`, `mod` and `tv566` in `damage`'s home (+8), where ours already has `kind`, `f`, `tv562`, `d`; in ours var and mod conflict with kind and with each other (LiveOnDef), so no colouring of our elements gives the original's: its liveness differs (a source question: slotwant) |
| 0x439460 NavMesh::trace | 0x2c / 0x30 | not membership: the original has `dy` in `x`'s home, which conflicts in ours (the row's own lead: the by-value parameters used directly, no shadow locals), and one callee-saved push fewer (register allocation) |
| 0x4ebfd0 Screen::process | +4 in the original | not membership: the original stores the zero through extra 4-byte slots (`mov [esp+0xc], 0; mov eax, [esp+0xc]`), elements our IL does not have |
| 0x487c40 Effect::animate | 40 / 40 on today's slice | the frame size already agrees (the row's +8 predates the source); 5 of 31 elements at the original's offset. The search's 8 candidates (`csplit _p$62678`, `_p$62634`, `tv1079`, ...; `cjoin _pair$ _p$62634`) are each no closer (823 -> 823..827): the differences are colour order and other code, not membership (bdiff 818) |
| 0x529ec0 Screen::f_529ec0 | 0x8164 / 0x81bc | not measured as membership: 22 sorted colours, 27 of 30 elements elsewhere, sort keys (uses) differ; slot lines refused `noslot`, `cwidth _this$ 8` above the cap |
| 0x4465e0, 0x484590 | 0xb0 / 0xa0, 0x148 / 0x150 | not measured (10 kB and 12 kB functions; the rows cite constant-register hoisting and reordered heads with the frame) |

So of the rows measured none is "an element c2 made, coloured differently": each original frame has elements,
liveness or sizes ours does not. csplit / cjoin give the answer quickly (refused conflict / size, or no closer) and
are the directive for a row where it is membership.

## Mount & Blade F16 papercuts (2026-11-30)

Seven reports of the M&B session (cl 13.10.3052, lane F16), each with its real case before and after. As everywhere
here, a forced build is an equivalent, never a match.

### The ICE: C1001 at `P2\main.c` line 148 in another function (0x448eb0, 0x49fa10)

**Cause [C].** The DLL numbered a file's directive lines with one counter, `nfdir` (every kind: the number in the log
lines), and kept the reg lines in `fdir[64]` at that number. ChoosePhysReg's hook looped `for (i = 0; i < nfdir; i++)
fdir[i]`, so a file of more than 64 lines of any kind made every ChoosePhysReg call of every function read past the
table into the DLL's other statics, and past the end of its data when the file was long enough: an access violation
inside c2, which c2's own handler reports as C1001 at main.c line 148, at whatever function was being compiled
(`vector<hnode>::_Insert_n` in 0x448eb0's unit, 231 lines; 0x49fa10, 733 `slot` lines alone). The subsets that
compiled were short enough to stay inside mapped memory. Besides the crash, a reg line after the 64th line was
`bad`, and each other kind's table capped silently at 64 (slot, scratch, order, swap, fpreg, spill) or 32 (corder):
the 448 file's lines 65 on were never read, and a corder chain kept its first 8 names (0x49fa10's has 111).

**Fix.** reg lines have their own count (`nfreg`) and table index, with the line number in the entry; every loop runs
over its own table's count. Tables: 512 lines per kind (slot 2048, slot moves per function 2048), corder chains of
256 names, lines of 32 KB; a line past a limit is `bad (too many ...)` / `bad (a line longer than ...)`, never cut.
The rule kept: **a directive is refused, it never makes c2 crash.** A traced compile that fails now ends c2force
with cl's output, one `# ERROR c2force: the forced compile failed (cl rc 2): ...fatal error C1001...; directives:
FILE` line on stdout and stderr, and exit status 2 (M&B c2force_derive printed only "round 1: None (nothing
derived)"). c2trace caches a traced compile only when its log ends with the DLL's `# end seq` line: a compile
killed with its caller left a 5 MB head of a 100 MB log in the cache, replayed as a trace without the function (the
swap derive then said `1 no function`). Probe: 701 lines (600 slot and 100 scratch lines for another function, then `reg _sum i esi`): applied, no
crash. The old DLL reads past `fdir` there.

| case | before | after |
|---|---|---|
| 0x448eb0 Agent::ai_update_control, 448_full.c2force (231 lines) | C1001 | compiles: 16 applied, 125 refused, 90 not reached (the file names another revision's scopes) |
| 0x49fa10 Operation::execute, 733 slot lines | C1001 | compiles: 631 applied, 102 refused (aligned 1344 / 4520 -> 2605 / 4530) |
| 0x49fa10, the derived corder (111 names) | applied 8 names | the whole chain, 3029 / 4532 (worse: in a derive drop_worse leaves the colour kind out; the M&B run never got there, its round 1 died of the slot ICE) |

### `fpreg VAR#k`, `spill VAR#k`

`fpreg FUNC VAR#k st|mem` (`--force fpreg:VAR#k=st`) acts on the k-th x87 web named VAR, with `reg VAR#k`'s numbering:
the k-th row of that name in the `regs` report (pop order). The DLL acts where FPAddToPriorityList inserts a web,
before any pop, so it counts inserts (`VAR#j`: the j-th web of the name inserted); c2force translates k to j from
the unforced compile's FPColor events (each row's web is the last insert of its GLOBREG before the pop, drop or
split that made the row) and writes j into the DLL's file. The forced compile inserts the same webs in the same order
up to the first one it changes, so one `#k` line of a name is exact; with several the later ones count on the forced
order, and the report names the web each applied to. A k with no row is `not reached: c has 3 x87 web(s) in the regs
report, not #4`.

M&B 0x4b3ce0 Party::plan_order (three webs named c: the first, split, and its two pieces, spilled as worthless):
`c#1 st` applied (web 4a, as `c st`), `c#2 st` (web 52) and `c#3 st` (web 54) applied to the pieces, `c#4` not
reached; before: `not reached: no x87 web named c#1`. Aligned against the original (unforced 21 / 11): `c#1` 43 /
24, `c#2` 29 / 15, `c#3` 71 / 91, so none of the three alone is the original's choice there.

`spill FUNC VAR#k` is the same: the k-th regs row of VAR, translated to the k-th web of that name SpillObvious looks
at (its `so` events in the regs report; the DLL counts those sightings). Before, `this#1` was compared whole with
the web's name and never matched (M&B 0x4b2c00: `spill this#1..#3` echoed, nothing spilled, DIFF unchanged). M&B
0x4b2c00 (its slice source, Party::tick): one regs row of `this` but five SpillObvious sightings (the first web and
four pieces); `spill this` spills them all (aligned 287 / 156 -> 324 / 171), `spill this#1` the web that had ebp
(-> 290 / 106), `this#2` is `not reached: this has 1 web(s) in the regs report, not #2`. Probe: spill.c walk `p#1`
applied as `p`, `p#9` not reached, run equal.

### Derive gaps: spill votes, fpreg `mem`, fpreg names

- **spill.** A register operand of ours against a register the original reloaded from a stack slot within 6
  instructions (through copies) now votes memory, as an address base already did; and every value with a memory vote
  is a candidate (the ones with more memory than register votes first), since a value the original keeps in a register
  for a stretch and in memory after it has more register votes and a whole spill can still be closer: the compile
  decides. M&B 0x41a6b0 (`_Insert_n`, the 41a_h2 file without its spill and sswap lines, `--derive spill`): `0
  value(s)` -> `_Newvec:2/6`, `spill _Newvec` kept, aligned **64 / 15 -> 7 / 0** (the hand result).
- **fpreg mem.** The search tries `st` for each x87 web c2 left off the stack, then `mem` for each it kept there, at
  most 12 of each (0x48a420 Mission::get_frame: none off the stack but temps, so nothing was tried; now `t`, `s` and
  the stack temps are tried as `mem`). Probe: nest3 forced with `a mem` as the original: the search finds `a mem`,
  bdiff 0.
- **fpreg names.** A candidate is named as the DLL takes it: an aggregate field's `t+4` for its `local<key>` row
  (`Func::fields` in regs.rs, as before; M&B 0x4b3ce0's `local386`, `local392`, `local234`, `local226` are `w+4`, `e+4`,
  `s+4`, `b+4`), the plain name for the first web of a name and `VAR#k` for the k-th web after it (before, a name
  with several webs was one candidate). Not done: the `local339 local345 ...` of the F16 session's 0x48a420 (a
  revision returning the matrix by value, not in the M&B checkout) are, as far as the DLL's rule says, members of a
  class whose base symbol has no name either (an unnamed temporary: the by-value result), so field_name has no
  `VAR` to give; naming those needs the listing's `$T` names tied to the base SYM, which the trace does not carry.

### Three slots at one offset; overlap refusals name the elements

The slot derive put M&B 0x42a480's `_t$`, `_tmp$` and `$T98787` at -32996, the original's shared slot, and every one
was refused. Two derived moves onto overlapping bytes of elements live at the same time in our compile (LiveOnDef
either way, or fl6 & 4) can never both apply; the derive now keeps the best-voted move of such a group and skips the
others with the reason: `skip _tmp$ -> -32996: 2 of 2 votes; not derived: the original has it at -32996 with _t$ (16
bytes at -32996), which ours keeps live at the same time (the original shares that slot: one variable or a scope
there, a source lever; slotwant --want with:_tmp$,_t$)`. `$T98787` shares a colour with `_t$` in ours, so its line
stays. The DLL's overlap refusal names every element live on the wanted bytes, each with its offset and size and
`(moved)` for one another line moves, and the report adds the element's size and the wanted range:
`slot _bmax$ -32964 REFUSED _bmax$92732 (elem 8, 16 bytes, kept at -32980; wanted -32964..-32949): overlap
(_t$92726 at -32964 size 16 is live at the same time; $T98787 at -32964 size 16)`. 0x42a480 stays 27 / 16: its
moves form a rotation that `_tmp$` (left where it is) blocks, which is the source lever above.

### `--func 0xVA`, template instances, long names

M&B's `c2force_derive` found a row's symbol only from a `// @ 0xVA` marker (most rows have none: their names are in the
module's match/manifests rows) and needed `--func`. c2force itself now takes `--func 0xVA`: the definition after a
`// @ 0xVA` line in SRC (comments and blank lines skipped), else a comment that names the function after the address
(`// 0x4caa40  graph_obj::combine`, a slice header); M&B 0x4b3ce0, 0x418e90, 0x42a480, 0x48a420, 0x448eb0 resolve.
When `--func` fits several functions (17 instances of `_Insert_n`) and `--asm-vs` is given, the one whose instruction
count in our listing is nearest the original's is taken when no other is as near (printed). A name the trace cut to
79 characters is completed from our listing's PROC lines. The minimizing of a `--land` with `--directives` is the
wrapper's: c2force minimizes given lines too (`--directives F --asm-vs O --write-directives OUT --minimize`, when the
forced code is the original's), but c2force_derive passes neither `--write-directives` nor `--minimize` for a
`--directives` round.

### Address-folded adds: `swap` reads `[base + index]`

**What [C].** An integer OPADD whose result is only an address is folded by codegen into the memory operand
(`[t138+t67*1+0]` in the codegen IL), so its tuple is no instruction: opsites called it `gone`, and the derive never
emitted the swap that decides which register is the base. The sort's first operand is the base: `swap K` flips
`[edx+ecx]` to `[ecx+edx]` (M&B 0x4caa40 `swap 844`, by hand: 18 / 8 -> 16 / 7).

**How it is read.** The sort records no pointer to the address it became, and tuple memory is reused after codegen.
opsites.fold_addresses pairs, per source line, the k-th pass-2 OPADD sort of two non-constant operands (a constant
third operand allowed: `[a + b + 0x48]`) that is no codegen tuple with the k-th two-register address of the codegen
IL (an address repeated with the same two temps counted once), only where the two counts are equal. A scale-1
address is found in the final IL by its temps (`[ecx=t138:1004+eax=t67:1004*1+0]`), and the `sib` site of that
instruction is the sort's site: paired with the original's like any site, `same` or `swap`. A scaled index (`[p +
i*4]`) is fixed by codegen (reported `gone`, with that reason); a line whose counts differ is not paired.

Probe: tests/data/c2force/sib.c `sib` (`*(char *)(a[1] + b[2])`), forced with the swap as the original: the derive
finds it, bdiff 0, on 13.10.3052, 13.10.3077, 14.00 and 15.00.

M&B 0x4caa40 PolyMesh::combine (the 4ca_h1 file without its swap line, `--derive swap`): `164 fixed, 41 gone, 1
n-ary, 13 same` -> `164 fixed, 36 gone, 1 n-ary, 18 same`: five address-folded adds read (`mov ecx, [esi + eax +
0x48]` three times, `lea eax, [eax + ebx - 0x34]` twice), all the original's order already. **`swap 844` is still
not derived.** Its add is codegen's `lea t3137 <- [t3047 + t3134]` on line 89, which stays an instruction (the
two-address `add ecx, esi`: the sort's tuple is no instruction, its lowered lea is); the SIB that differs, `mov edi,
[edx + ecx]` against the original's `[ecx + edx]`, is a use of t3137 on line 90 (`[t3030 + s1081]` in the codegen IL,
s1081 a copy of the lea's result) folded into the load after the copy is coalesced. Reading that needs the copy chain
from the sort's lowered lea to the address it ends in, which fold_addresses does not follow; `swap 844` by hand stays
the lever (18 / 8 -> 16 / 7).

## Mount & Blade F17 (2026-11-30): sort ordinals, and an add materialised before its first use

### `K` in `symkeys.py sites`, `events` and opsites

`swap FUNC K` takes the sort's 0-based ordinal among all of the function's sorts (every OptFuncExpr pass), and no
listing printed it: F17 found 0x44eb00's four SIB swaps only by anchoring on a derived `swap 311` and counting rows.
Every listing of sorts now prints it, from one helper (`symkeys.sort_ordinals`, also what the swap derive uses):

```text
$ symkeys.py sites SRC --func append_skinned --asm-vs 0044eb00.s -- ..     (opsites: one row per pass-2 sort)
K  263 line   15 OPADD       gone      ours: $o1992 (key 1288), $o1514 (key 1154)
K  311 line   45 OPADD       swap      ours: $o2048 (key 1308), $o1576 (key 1204)   want: $o1576 (key 1204), ..
$ symkeys.py sites SRC --func F --pass 2 -- ..                               (every sort, with weights)
K    5 pass 2 line    2 OPADD      1st [$o26 key 64+0]   SU1 n2 h0076
$ symkeys.py events SRC --func F -- ..                                       (the event index first, then K)
    84 sort  K 5 pass 2 line 2 OPADD: [$o26 key 64+0] .. | [$o25 key 65+0] ..
```

The 0x44eb00 rows F17 swapped by hand print as `K 263`, `K 298`, `K 349`, `K 356` (the slice source s0044eb00.cpp).
A `swap` row of opsites is `swap FUNC K` as printed. Probe: tests/probes/c2force.py `sib` (the derived swap's K is the
K `sites` and opsites print for that OPADD).

### `lea p, [a + b]` then `[p + d]`, against `[a + b + d]` then `add a, b`: a source spelling, not a choice

M&B 0x5181c0 (`GameData::weekly_report`, 10 / 6 with every kind derived, its last 5 instructions) and 0x4b5c30
(`march_time`, the same at 6 sites): the original builds the element pointer with `lea esi, [edx + eax]` and loads
`[esi + 0x30]`; ours loads `[esi + edx + 0x30]` and adds `add esi, edx` after it (opsites: the sort `gone`).

**What makes ours [C, traced on 13.10.3052; tests/data/c2force/addrfold.cpp `fold`].** Two steps, neither a choice:

1. `Troop* tr = &troops[ids[j]];` with every later use through `tr` reaches Color as `_imul2 t198 <- t189, 1288;
   add t196 <- t198, t939; mov _tr <- t196`: the add's result is a single-use temp copied into the variable.
   `SubsumePseudos` (end of Color, before RewriteAsReal; 13.10.3052 10763acb, 14.00 10b0f550) merges that chain: the
   two-address add's dying source into its destination, and the temp into `tr` (here esi): at RewriteAsReal the code
   is `imul tr; add tr, t939`, one register. Its tests for a 4-byte value are interference tests (the coloured
   register's conflict bit, `ItfPartialInterf` over the uses; read in the 14.00 decompile); the register-number test
   (eax / ecx / edx) applies only to byte values. So c2 merges every such chain it legally can, and with `tr` forced
   elsewhere (`reg ur#k edx`, 0x4b5c30) the code becomes `add ecx, esi; mov edx, ecx`, not a `lea`: no choice left
   at that point gives the original's code.
2. 13.10's Riscify splits the memory operand of the add (`mov edx, [ebx+0x13a00]`), and the scheduler finds the field
   load ready with only a breakable predecessor, the `add esi, edx` (SchmdDepIsBreakable kind 2, `add r, r2`: 13.10
   keeps it, 17.00 undoes it, sched17.md 1.6.1); its priority issues the load first, and SchmdBreakDep rewrites
   `[esi + 0x30]` to `[esi + edx + 0x30]`. That is an issue order, and `order R <add> < <load>` (or `hold`) already
   keeps the load after the add (addrfold.cpp `fold`: `order 2 7<8` gives `add esi, edx; mov eax, [esi+32]`), but it
   is still not the original's code, which has no two-address add. 14.00 and 15.00 keep `add esi, [mem]` (no Riscify):
   nothing to break.

**What makes the original's [C, real compiles on 13.10.3052, 13.10.3077, 14.00, 15.00].** The same address read once
more as an expression: `if ((troops[ids[j]].flags30 & 0x10) != 0)` with `tr` for the rest (addrfold.cpp `lea`). The
optimiser numbers `&troops[ids[j]]` once; the value has several uses, so it is a Color web of its own, defined by the
add itself, and `tr` is a copy of it that is propagated away. The add's destination is then a variable, not a dying
temp, so the index keeps its own register and the add is a three-address `lea esi, [eax + ecx]` (LoFinalLower), whose
use `[esi + 32]` follows it. Spellings that give `[a + b + d]`: a pointer local or reference with every use through it,
`units + u`, the index in a named local, the pointer declared outside the loop. Spellings that give the `lea`: the
first test through the array expression (`units[u].type_flags`) with the pointer kept for the rest, or no pointer local
at all (`units[u].x` at every use, when nothing between the uses can change the array's base).

| row | before (F17 file, every kind derived) | the source edit | after |
|---|---|---|---|
| 0x5181c0 | 71 / 10 unforced, 10 / 6 forced | game_tick.cpp line 635: `if ((troops[ids[j]].flags30 & 0x10) != 0)` | **0 / 0 unforced**, no directive (aligned bdiff / rdiff: stock c2 gives the original's code) |
| 0x4b5c30 | 167 / 89 unforced, 65 / 36 forced | party_map.cpp lines 2010, 2012: both type tests `units[u].type_flags` (`ur` kept for `->weight`) | 106 / 59 unforced, the 6 sites the original's `lea edx, [ecx + esi]; mov ecx, [edx + 0x1c8]`; every kind derived again (14 lines, all applied): **4 / 4** forced, what is left the induction pointer's base (`lea ebp, [esp + 0xf0]`, the original's `+ 0xe8`, and its `[ebp - 4]` / `[ebp + 4]` reads: which element the pointer starts at) |

Only the first test changed (2010 alone) gives `cmp byte ptr [ecx + 0x1c8], 0xb` (one use of the type left; 181 / 96):
the original tests the masked value twice, so both tests have to read it. No directive: a forced build can only make
choices c2 makes, and neither the IL shape nor SubsumePseudos's merge is one.

## Mount & Blade F17 (2026-11-30), part 2: unspill, mixed-vote webs, a loop's hoisted fields

Three gaps from lane F17 (cl 13.10.3052; aligned bdiff / rdiff of the forced listing against the original). The
first is `unspill` (section "Constants"); the other two:

### 0x5284a0 MissionBlocker::update_view: the copy `mov esi, eax` is a Color web's register, not RegSimpleAssign's

**What it is [C].** F17's set (7 scratch picks, 2 orders) leaves 27 / 3, all in one stretch:

```text
ours:  mov ecx, [g_mission]; mov eax, [ecx+92]; test eax, eax; ...; mov ecx, [ecx+28]; mov edx, eax
       and eax, 0xf; imul eax, eax, 0x5928; shr edx, 4; add eax, [ecx+edx*4]; mov esi, eax
orig:  mov eax, [g_mission]; mov esi, [eax+92]; test esi, esi; ...; mov edx, [eax+28]; mov ecx, esi
       and esi, 0xf; imul esi, esi, 0x5928; shr ecx, 4; add esi, [edx+ecx*4]
```

The `and` / `imul` / `add` chain's destinations (t817 and the temps before it) are `RewriteAsReal or RegSimpleAssign
without a RegAssign call (a destination that takes its source's register)`: no pick happens there, they inherit the
register of the value the chain starts from, `player_id`'s load t1211, a Color web. In ours t1211's first web is eax,
so the chain is eax and the result needs `mov esi, eax` into `a` (esi); in the original that web is esi, so the
chain ends in esi and the copy is coalesced away. The choice is ChoosePhysReg's for `t1211#1`: **`reg t1211#1 esi`
on F17's set: 27 / 3 -> 4 / 1** (`#2` and `#4` are refused interferes, g_mission holds esi there; `#3` is worse, 77 /
11). RegSimpleAssign's destination rule itself is no choice (a two-address destination takes its source's register;
`scratch` forces the picks RegAssign does make), so no new directive.

**Why the derive missed it, and the fix.** t1211 has four webs (eax eax eax ecx); only the first differs, so its votes
were `eax->esi:4` against more agreeing ones: `skip t1211: mixed votes` and no line. The constants' web search (k0#k
per colouring) now runs for every value with mixed votes that has colourings (at most 3 values: one wanted register
before several, then the most differing votes; 6 compiles each): `# t1211 web search: 4 colouring(s) (eax eax eax
ecx), the differing votes want esi:4` -> `reg ... t1211#1 esi (bdiff 4 rdiff 1)`. A skip of an inheriting temp now
names the web it inherits from: `skip t817 -> esi: ...; it takes its register from t1211, a Color web: a reg line for
that one moves it` (the chain followed through the final IL, up to 6 steps). Probe: force.c `twowebs` (i's two webs,
the second forced to edx as the original): `skip i: mixed votes`, the search writes `reg _twowebs i#2 edx`, bdiff 0
(13.10.3052, 13.10.3077, 14.00, 15.00).

**Round 1 from nothing** (`--asm-vs`, every kind, the module as F17 had it): `reg t1211#1 esi` and one order chain,
**52 / 6 -> 4 / 1** (F17's three rounds without it: 27 / 3). **Left (4 / 1):** `mov esi, [g_mission]` before the
`je` that ends its block in ours, after it (in the successor) in the original: the derived `order 123 5 < 6 < 4`
is refused not-ready on a control edge (`cut:4>6 control`): the load is in the branch's block in ours, so no issue
order moves it past the branch (a cross-block placement before allocation, the "cannot force" table's row).

### 0x40dc50 vector<vector4>::_Insert_n: `_Tmp`'s +8 / +12 loaded before the fill loop

**What decides it [C].** The original's two loads before the loop (`mov edx, [ebp-0x68]; mov esi, [ebp-0x6c]`) are
the enterloads of register webs for `_Tmp`'s fields z and w, live across the loop; x and y have no register and go
through ebx in the loop. `_Tmp`'s address is passed to calls (`lea ecx, [_Tmp]` twice, both sides), so its fields are
*aliased* candidates (regalloc.md 7: EnumerateSymbols puts an address-taken local's fields in `_GrgBvAliasedCands`).
Globregs makes webs for those only over a loop where nothing kills them: GrgAvoidLousyLoadsInLoops (14.00 10b57c60,
read; the block sets' meanings [I]) takes, per loop, the aliased candidates in its blocks' +0x34 sets minus those in
their +0x2c / +0x30 sets (referenced, minus killed) and adds them to the +0x34 set of the loop's +0x14 block (the
landing pad), so Enterloads puts the load there. In ours `_Tmp`'s
fields (s305, s306, s308, s309) have no web at all: they are memory operands at Color's entry (`il --at
@FoldTooCheapDefs@8`), no regs row, no spill/defer. So the difference is made in Globregs, before every Color
choice: there is no web to give a register, to unspill or to keep from folding, and **no c2force directive reaches
it** (and none should: which candidates get lifetimes is the kill analysis, not a heuristic).

**What the source changes (tried, the module copied, stock 13.10.3052).** A small reproduction (`_Tmp = val`, its
address passed to a call inside a try, then a call, a copy_backward loop and the fill loop) gives exactly the
original's pattern (edx = +12, esi = +8, ebx for +0 / +4), so the loop shape and the EH frame are not the cause.
In the M&B function, deleting `_Mylast = ucopy_in(_Oldend - _Count, _Oldend, _Mylast, this->_Alval);` from the third
arm (not a fix, a probe) makes two of the fields registers across the loop (two webs of 1 reference, prio 28; the
loads move before it): the `_Uninit_copy` call is what kills them in ours, while the original has the same call and the same code up
to the loop. No spelling tried hoists: `std::fill` (an out-of-line call, 114 / 24), `std::copy_backward` (175 / 50),
`const T v = v0;` in fill_range (105 / 10, the loads still in the loop), `_ITER_BASE(_Where)` instead of `where` at
the fill (110 / 10) or everywhere (110 / 10), an index loop (296 / 55). The lead left is why that call kills `_Tmp`'s
fields in ours and not in the original: a points-at difference of what the call can reach (the allocator reference
`this->_Alval`, `_Mylast`'s store), for `calleesum.py` / `c2trace.py il --diff` around `@Globregs@4`.

**4b2c00 (`spill this#k`, every k worse):** not looked at further; nothing in the two items above bears on it.

## Mount & Blade F18 (2026-11-30): a constant's register the original gives a variable, a frame element too large

Two papercuts from lane F18 (cl 13.10.3052; aligned bdiff / rdiff of the forced listing against the original; the
sources copied to a scratch directory, M&B's tree untouched).

### 0x4b7460 Party::update_nav: ebp holds the zero where the original holds `mode`

**`spill k0` reaches coloured constant webs [C].** It did when M&B ran it (c2scope cd36099 printed `no web named k0
went through SpillObvious` only because the DLL's spill point did not know k-names yet). SpillObvious looks at every
web after Spillcosts, coloured or not, so `spill FUNC kV` is the same rule as `spill` for any web: the benefit set
below every load cost, a choice c2 makes itself for any web whose benefit is not positive (section "Spill"). Nothing
new was needed. On today's party_map.cpp it applies to two zero webs (web 1: nrefs 15, benefit 4; web 0x23: nrefs
15, benefit 2) and makes the row worse: **46 / 24 -> 59 / 29**. The zero is not the difference.

**What the original has [C].** At the `tf` selection the original loads `kind` once into ebp (`mov ebp, [esi+0x5998];
cmp ebp, 1 .. cmp ebp, 2 .. cmp ebp, 3`) and keeps it across the `is_live` / `get` calls of the `kind == 2` arm;
ours re-reads the member each time (`mov eax, [esi+22936]; cmp eax, 1; cmp eax, 2 .. cmp dword ptr [esi+22936], 3`):
a call may change `this->kind`, so c2 cannot keep the member in a register over it. There is no value `mode` in our
source (`reg mode ebp`: `not reached: no web named mode`): the original's is a local copy, `int mode = kind;` before
the three tests, a source spelling. With it (scratch copy, one line added) the local is a Color web; unforced it gets
eax (pop 24, benefit 8), and **`reg mode ebp` applies**, after which Color finds no register for the zero's second
web and spills it by itself (regs: `imm0 None -> spill/defer`): the original's `test eax, eax` and `mov [..], 0`
immediates follow with no spill line. Rounds on the copy:

| source / directives | bdiff / rdiff |
|---|---|
| today's source, unforced | 46 / 24 |
| today's, `spill k0` | 59 / 29 |
| `int mode = kind;`, unforced | 63 / 41 |
| + `reg mode ebp` + 2 derived orders | 29 / 19 |
| + `tailmerge L77,L91 off` (`--derive flow`: ours merged the `kind == 2` / `kind == 3` arms, identical code; the original keeps both) | 13 / 4 |
| + `Party* q = m->get(d); tx = q->pos.x; ty = q->pos.y;` (ours had a dead `add eax, 48` from `float* q = &..->pos.x`) and `target_pos = dest;` (a two-dword copy: both loads, then both stores, as the original; the two member stores ordered by a memory edge otherwise), directives `reg mode ebp`, `order 14 5 < 4 < 6 < 7`, `tailmerge L77,L91 off` | **5 / 1** |

Left: one instruction, the start_path-failed exit's `pop edi` before its two stores in the original (after them in
ours). The line numbers in `tailmerge` are the copy's (one line more than today's file).

**`spill VAR#k` numbering for constants (fixed).** `k0#k` is the k-th regs row (pop order), sent to the DLL as the
sighting number SpillObvious gives that web (spill_ordinals). Two traps, both here: (1) a constant's k-name was read
from the regs rows' GLOBREG -> name map, and GLOBREGs are reused across Color passes (pass 1's g_game web sat at the
address of pass 2's zero), so a g_game sighting counted as a k0 one and `k0#1` could go out as #2, never reached; the
name now comes from the sighting's own pass (Spillcosts' candidate, `immof[(pass, gr)]`), the rows' map only as the
fallback for a constant's sighting, and the row is matched by (pass, GLOBREG, web); (2) pass 1's zero web (nrefs 15)
was marked at InsertSplitPoints and removed before its pop: SpillObvious saw it, the regs report has no row for it.
Plain `spill k0` reaches it, `k0#2` cannot name it: `not reached: k0 has 1 web(s) in the regs report, not #2;
SpillObvious looked at 2 web(s) of k0: 1 of them have no regs row (no pop: a web cut into pieces before it, as
InsertSplitPoints does), so no #k (`spill k0` without #k reaches them too)`. A `#k` line's fates are read from the
rows of its (GLOBREG, web), not every row at that GLOBREG. Probe: c2force.py `c2force_spill_ordinal_tests`
(offline).

### 0x51a420 MapScreen::set_label: frame 72 against 60, `cjoin _pt$ _pos$` refused conflict

**What the original's frame is [C].** Reading its accesses with the push depth (sub esp 0x3c, push esi/edi, later
ebx/ebp): `show` at frame +3, `this`'s home at +4, `pos` (16 bytes) at +0xc, the two tstrings at +0x1c and +0x2c, and
`project(&pt, &pos)` passes `lea [esp+0x14]` at depth 16: `pt` at +4, `this`'s home. `project` writes `out->x`,
`out->y` only and `set_pos` reads `p[0]`, `p[1]`: the original's pt is an 8-byte pair in the colour of `this` (dead
by then), where ours declares `vector4 pt` (16 bytes) and opens a colour for it. So it is not a membership choice:
pt and pos are live together in both (the call takes both), cjoin is right to refuse, and the derive's old reason
("the original has it at -52 with _pos$ (16 bytes at -44) ... shares that slot ... slotwant --want with:_pt$,_pos$")
misread a partial overlap as a share.

**slotwant agrees:** `--want frame=60 --want with:_pt$6952,_this$`: `_pt$6952 (size 16 ...) colour 2 is refused for
size (16 > 2 x the colour's size then)`; the model's best edit meeting both is `size:_pt$6952=8` (frame 60). No
catalogue lever (size levers are for arrays); the spelling is a pair type: `struct pt2 { float x, y; }` for `pt` and
`project`'s `out` (scratch copy): **frame 60, every element at the original's offset**; full derive 187 / 124 -> 61 /
56 (today's declaration, full derive: 80 / 71, frame 72). The rest is registers and the pos copy's interleave.

**Messages (fixed).** The slot derive now tells a share from a partial overlap: `skip _pt$6952 -> -52: ...; not
derived: the original has it at -52 and _pos$ (16 bytes) at -44: their bytes overlap at different offsets, which no
colouring makes (a colour's members share its base; not a `cjoin`, and ours keeps them live at the same time); the
original's _pt$6952 is at most 8 bytes (ours 16): its type or size differs, a source question: slotwant --want
frame=60 (its model's size:_pt$6952 edits)` (with a `--want with:X,M` when another element is read at the lower
offset). A `cjoin` refused `conflict` / `size` adds: colorElemental's own test, no colouring of our elements joins
them, `slotwant.py ... --diag` for the wants, and that partly overlapping offsets mean a smaller element, not a share.

## Flow: cross-block placement after allocation (M&B papercut 3, 2026-11-30)

```sh
# every site of the function c2's late flow optimiser met, with its own choice (nothing forced)
uv run tools/c2force.py SRC --func F --force flowlog: -- FLAGS
# a merged tail kept in both arms; a 15-byte tail merged (and not copied back); a small join not copied over its jmp
uv run tools/c2force.py SRC --func F --force tailmerge:L7,L14=off
uv run tools/c2force.py SRC --func F --force tailmerge:L4,L8=on --force codemotion:L4=off --force codemotion:L8=off
uv run tools/c2force.py SRC --func F --force codemotion:L4=off
# derived: the flips that bring the forced code closer to the original, one trial compile each
uv run tools/c2force.py SRC --func F --asm-vs orig.s --derive reg,slot,scratch,flow,order --write-directives F.c2force -- ..
```

After register allocation c2 still moves code between blocks: `FgDoLateFlowOpts` mode 2 (il_fg.md section 7) merges
common tails and heads and removes cross jumps, then `FgCodeMotion` (section 8) pulls blocks up to their only jump and
copies small joins over the jumps that reach them. Each of these is a choice between correct alternatives (two copies
of identical instructions or one; a `jmp` or the code it reaches), made by a size rule or by what matched. A file line
(or `--force KIND:SITE=on|off`) makes one site go the other way:

| directive | c2's decision | the point (13.10.3052 / 14.00), and what the DLL changes |
|---|---|---|
| `tailmerge FUNC L<a>,L<b>[#k] on\|off` | FgDoCommonTailMerge, the pair of jumps on lines a, b (il_fg 7.2): merge the matched tail when size + credit > 20 (/O2) | off: the backward walk's match count becomes 0 at the walk's end (107ac90f / 10b30a1f): no merge; on: at the size rule (107afab8 / 10b30b6a) size + credit set to the limit + 1: merged |
| `codemotion FUNC L<a>[#k] on\|off` | FgCodeMotion pass 2: copy the code at a `jmp`'s target (up to its branch or return) over the jmp when its size is <= 20 | the copy test `cmp size, limit; jg` (107ac40a / 10b31866): off sets the size above the limit, on sets it to 0 |
| `blockmove FUNC L<a>[#k] off` | FgCodeMotion pass 1: move the block a jump reaches (entered only by jumps) to the jump. cl 17.00 x86 also pass 2's move: a `jmp` whose target block is not entered by falling into it (an unconditional jmp elsewhere before its label, no label inside it) gets that block pulled up behind it, whatever its size (flowlog: `blockmove L<a>#k pull`) | FgCanMoveCode (1079af16 / 10b319b0) returns 0; the pull (17.00.61030 x86 0x50de26c9, before the move test): the "a label inside" flag is set, so c2 takes its no-move path (its copy test, `codemotion`) |
| `headmerge FUNC L<a>[,L<b>][#k] off` | FgTryHeadMerge (the jcc on line a) / FgDoCommonHeadMerge (jumps a, b): hoist the instructions both successors start with | the call returns 0 (1078ceb5, 107ac958 / 10b2eb00, 10b31050) |
| `ftail FUNC L<a>[#k] off` | FgTryTailMerge: the jmp's block against the code falling into its label, no size rule | the call returns 0 (1079aa64 / 10b2e1b0) |
| `crossjump FUNC L<a>[#k] off` | FgCrossJumpRemove: `jcc; d = s1; jmp; L: d = s2` -> `d = s1; j!cc; d = s2` | the call returns 0 (1079adde / 10b2e700) |
| `flowlog FUNC` | nothing forced | every site of FUNC is logged with c2's own choice |

**Sites.** A site is named by the source line(s) of its jump(s) as the tuple carries them (tuple +0x14: the line
relative to the function's first line, what `c2trace.py merges` prints as `l<n>`; the listing's `; N :` comment minus
the line of the function's header), a tail pair by both lines in ascending order. `#k` picks the k-th site of that
name in the order c2 meets them in the function (several jumps on one line); without it every site of the name.
Lines can differ between builds by one statement (13.10 gives a jump the line of the statement before it more often:
flow.c `tshort`'s pair is L4,L8 on 14.00 and 15.00, L5,L8 on 13.10), so a directive file belongs to one build, like
every other kind. `flowlog` (and every compile with a flow line for the function) logs each site as `# c2force flow
FUNC KIND SITE walk M` / `size S limit L` / `call R` (R: the skippable call's return value, nonzero when it merged,
moved or removed something there; **`cse` is the other way round**: GoptCantCse's 0 means nothing forbade it, so the
expression was combined there and `off` changes the code, nonzero means c2 kept it apart itself).

**Legality [C].** Each flip is the other outcome of a heuristic over code that is correct either way: the size rules
only weigh bytes against a jump (a tail merge needs the matched instructions to be identical, `FgMdInstrsMatch`,
which still decides what matched; a copy copies whole instructions up to a branch or return, and the checks before
the size test, EH labels and POGO probes, still apply); `off` of a call is the call finding nothing to do, which it
reports with 0 and no change. Nothing is refused; a directive whose site c2 never met is `not reached`, one whose
site already went that way `same` (both are left out of `--write-directives`). At most 8,192 flow lines a compile (512
until 2026-12-22): a line past that is reported `bad (too many flow lines: ...)`, and c2force17 and prove_layout stop
with the number of lines dropped; a function with more than 4096 sites
of one kind logs `# c2force flow FUNC: more than 4096 KIND sites, the rest not named` once for that kind, and a
directive for an unnamed site is not reached. The cap was 4096 sites of all kinds together until 2026-12-18: copyprop
and cse are met long before the late flow passes, so in a large function (LgoEvaluateZero: 14,102 copyprop sites) they
used up the table and no tailmerge, headmerge, ftail or crossjump site was ever logged or reached. Every forced probe below runs equal
to the unforced build.

**How [C].** The walk's end, the size rule and the copy test are probes inside the functions (the register or stack
word the next instructions test is changed). The others are function entries whose trampoline ends in `jmp [jt]`:
the DLL points jt at the displaced instructions (the call runs) or at a `ret N` stub with eax 0 (the call returns
at once, its arguments popped as its own `ret N` does); a frame on the return address logs the value the call
returned. The lines reach every compile of a run, the derive's too, through `C2FORCE_MORE` (c2trace.force_file joins
them after the run's other lines). Table key `force.flow` per build: each point's address, `ret N` for a skippable
entry, and three locations (14.00 in c2trace.py FORCE14, the others in tools/c2builds/*.json); `--hookchk` checks
each: an entry is the index's function of that name and returns with that `ret N`; the walk's end reads the match
count within 4 instructions; the size rule is `neg SPEED .. cmp TOTAL, SPEED; jg`; the copy test `cmp SIZE, LIMIT;
jg`. Builds: 13.10.3052, 13.10.3077, 14.00, 15.00 (17.00 x64: not ported; its tail merge points are in c2merges.py).

**What it does not cover, and why.** The placement decided before register allocation is not a post-allocation
choice: range analysis folding a test (M&B 0x464f10, 0x4552c0), a value hoisted out of both arms or sunk below a
branch by the optimiser (0x494e40, 0x471040, 0x4556d0's `or eax,-1`), loop strength reduction (0x492530: two induction
pointers or one), jump threading (0x42b080, 0x44c210), a duplication before allocation (0x518d70: the loop body per branch;
not FgEarlyTailDup, which only copies the block before the exit, "Mount & Blade F18" below) and the
block order, which is the reverse postorder of a DFS that visits a block's successors in reverse lexical order
(il_fg.md rule 1): it follows the source's order of the arms, not a choice (invert the `if` instead). A forced
register or slot changes which tails match (the compare is by physical register), so derive the flow lines after
the allocation kinds, as `--derive reg,slot,scratch,flow,order` does.

**Derive (`--derive ...,flow`, only when named).** After the allocation kinds and before order: one compile with
`flowlog` lists the sites, then each candidate flip is tried alone on top of the lines kept so far, one forced compile
each (at most 24): a tail pair that matched the other way (merged: off; refused by the size rule: on, and on with
`codemotion off` at both jumps, since FgCodeMotion copies a merged tail of 20 bytes or less straight back), a copy
test the other way, then block move, head merge, fall-through tail and cross jump off where the call returned
nonzero. A flip is kept when bdiff + rdiff drops (a flow flip changes the code's shape, which rdiff measures; a
frame-size difference elsewhere keeps every esp offset in bdiff, so neither alone ranks it).

**Probes** (`tests/data/c2force/flow.c`, `flowdrv.c`; `tests/probes/c2force.py`, 6 checks, the same on 13.10.3052,
13.10.3077, 14.00 and 15.00; every forced build linked with flowdrv.c and run equal): `tlong`'s 24-byte common tail
(merged) kept in both arms by `tailmerge off` (4 more instructions); `tshort`'s 15-byte tail (kept apart by the size
rule) merged by `tailmerge on` with `codemotion off` at both jumps (one instruction fewer; `on` alone is undone by
FgCodeMotion's copy, so the listing does not change); `cjoin`'s 12-to-14-byte join not copied (2 fewer), `cbig`'s
30-byte join copied (4 more); in `skips` the fall-through tail, both head merges and the cross jump c2 made, each
turned off (the call skipped, the code changes); the derive against `tlong` forced with its tail apart finds
`tailmerge _tlong L7,L14 off` (bdiff 0) and writes it.

**Mount & Blade (cl 13.10.3052, today's sources; c2force's aligned bdiff / rdiff against the original).** First
`--derive flow` alone on 15 category-e rows (scratch/hf of the 2026-11-30 session; each line kept is one flip), then
the rows where a flip helped with every kind derived, without and with `flow`:

| row | flow alone: unforced -> forced | the line(s) kept | all kinds, no flow | all kinds + flow |
|---|---|---|---|---|
| 0x4918d0 | 38 / 39 -> 38 / 18 | `codemotion L6 off`: the early exit jumps to the shared epilogue, as the original's `jne` does | 37 / 39 | 37 / **18** |
| 0x5179f0 | 99 / 53 -> 94 / 52 | `headmerge L34 off` | 60 / 48 | **55** / 46 |
| 0x494e40 | 82 / 26 -> 83 / 23 | `headmerge L35 off` | 37 / 16 | **31 / 11** |
| 0x49b630 | 49 / 39 -> 50 / 24 | `codemotion L10 off` (the epilogue copy) | 36 / 30 | 37 / **20** |
| 0x49f7c0 | 207 / 112 -> 201 / 106 | `tailmerge L22,L26 on` + `codemotion off` at both, `codemotion L38 off` | 145 / 106 | 144 / 104 |
| 0x51a420 | 108 / 58 -> 106 / 47 | `ftail L7 off` (the `jp` early-out keeps its own epilogue) | 23 / 17 | 23 / 17: with the derived registers the two tails differ, so nothing merges there (il_fg rule 13) |
| 0x518d70 | 238 / 152 -> 236 / 150 | `headmerge L20#1 off`, `headmerge L40#1 off` | | |
| 0x4ef9f0 | 942 / 440 | (old acceptance rule) `tailmerge L41,L41 off` 840 / 448, `codemotion L72 on` 880 / 495: the per-page copies the original repeats; 56 candidates, 24 tried | | |
| 0x4ef7d0, 0x464f10, 0x471040, 0x502920, 0x4c25e0, 0x52ba10, 0x4556d0 | no flip helps | 0x52ba10 measured over its 614-byte extent (68 / 12) | | |

None reaches the original's code: in every row a pre-allocation difference is left (below). The flips are the part
of each row that is a post-allocation choice; `c2trace.py merges` on the source with them says which register, call
target or size made c2 choose the other way.

**The 24 category-e rows (M&B docs/c2force_blockers.md), by what decides them** (7 / 5 / 12; measured here: the 15
of the table above and 0x492530; 0x4fc820, 0x5063e0, 0x503ed0, 0x514d40, 0x48eb50, 0x42b080, 0x44c210 and 0x4552c0
read from the table's evidence only).

- A flow choice is part of it (directive available; the rest is another category): 0x4918d0 (codemotion; left: the
  `push ebp` placed after the early exit, the loop's induction base +0xb0 / +0xa8), 0x5179f0 (headmerge; left: the
  22-instruction duplicate is no post-allocation site, x87 / load-fold residue), 0x494e40 (headmerge; left: the x87
  factor hoisted out of the second loop's arms by the optimiser), 0x49b630 (codemotion; left: frame 0x38 / 0x24 and
  the early-exit block placed last, block order), 0x49f7c0 (small; isel: `inc dword [eax]`), 0x518d70 (small; the
  per-branch loop body is duplicated before allocation, not by FgEarlyTailDup: F18 below), 0x4ef9f0 (tail merges of the per-page blocks; the
  original's copies differ in registers, so registers too).
- Allocation decides the merge (a register makes two tails identical or not; reg / scratch directives, not flow):
  0x51a420 (the `jp` early-out's epilogue: separate once the registers are derived), 0x5063e0 and 0x503ed0 (g_game's
  web split), 0x514d40 (g_game live range, a reused load), 0x502920 (count in a stack temp: spill / web, no flow
  site differs).
- Source shape, decided before allocation (no c2force kind): 0x464f10 and 0x4552c0 (range analysis folds the test),
  0x4ef7d0 (the flags of the earlier compare reused: no flow site changes it), 0x4fc820 (the `*3` store per arm: the
  original's source had it in both arms), 0x492530 (two induction pointers: strength reduction; its not-ready order
  pair is the store in the other block), 0x4556d0 (`or eax,-1` defined in the entry block), 0x471040 (the x87
  accumulators consumed before the branch), 0x48eb50 (a separate bool in the scan), 0x42b080 (jump threading of the
  if-chain), 0x44c210 (the null arm threaded to the exit), 0x4c25e0 (the `-1` store's block: no flow site; the source
  statement before the `if`), 0x52ba10 (block order: the mode != 0 block first, the arms' source order, plus the split
  entry).

### Mount & Blade F18 (2026-11-30): no `on` for cross jumps and head merges, FgEarlyTailDup, derive cost, regions

**`crossjump on` / `headmerge on` (also `ftail on`, `blockmove on`) are refused, with the reason [C].** An `on` form
exists where c2 weighs bytes against a jump: the tail merge's size rule and the copy's size test. The four others make
no size or profitability test (read in 14.00 and 13.10.3052): `FgCrossJumpRemove` (10b2e700) returns 0 unless the
code is `jcc L1; d = s1; jmp L2; L1: d = s2; L2:`: the instruction before the jmp and the one before its target are
both plain instructions (kind 0x0d, not 0x298, both operand lists, not leaf classes 5 / 0xd / 0xe / 0xf) with the same
final leaf (`TupAreSameFinalLeaf`), the second right after the jmp's label, a jcc to that label right before the first,
then `ItfPartialInterf` between the arms (and POGO's biased branch, only with profile data). `FgTryHeadMerge`
(10b2eb00) needs the target reached by this branch only (`FgOnePathToLabel`), then hoists the DAG-ready head nodes
`FgMdInstrsMatch` pairs that do not interfere with the branch's flags (`FgTupInterferesWithJcc`); no count or size.
A site where one of them did nothing is a site whose code differs or has the wrong shape: hoisting or crossing there
makes code c2 cannot make, often wrong code (the other path reads the old value). c2force refuses such a line (file or
`--force`) and says which tests exist; **`c2trace.py merges SRC --func F --pairs` now says per site why** (read off the
IL dump at the start of the iteration): a cross jump `no: different destinations: ... / ...`, `not two assignments`,
`the target's arm is not one instruction right after the jmp`, `no jcc ...`, `the arms interfere`; a jcc head
`no, 0 matched: the successors start A / B`.

- 0x4c25e0 (the `forced = true` byte store above the `jne` in the original): its 12 cross-jump sites all fail a shape
  test; the one at the store, `l57` (`goto chosen`), is `different destinations: mov _forced <- 1 before the jmp, mov
  edi=_sel <- _best before its target`: the jmp goes to `chosen:`, not over a one-instruction else arm, so it is no
  cross jump. The original's code is `cmp edi,-1; mov [next],-1; mov forced,1; jne chosen`: the store is done on the
  fall-through path too (a == -1, unreachable after a >= 0), which c2 never does for an assignment the other path can
  read; the source had `forced = true` before `if (a != -1)`. That spelling (one line moved; a copy in the scratchpad)
  compiles the store above the branch (`cmp eax,-1; mov [next],-1; mov forced,1; je`). Aligned bdiff / rdiff against
  the original: today's source unforced 51 / 5, F18's best forced 10 / 4; the moved line unforced 59 / 7 (a in eax),
  every kind derived 26 / 1, then round 2 with `reg a#2 edx` (F18's) on top: **4 / 1** (`reg a#2 edx`, `reg a#1
  edi`, 4 scratch, 2 order; t482 / k-1 are c2's own choice there). The 4 left are bdiff fields outside the region.
- 0x494e40 (the `mov [esp+N],edx` before the second loop's `jne`, in each arm in the original): after `headmerge L35
  off` (kept) the x87 prefix is per arm as in the original; the store left above the branch is `r = rand() % 15817`
  itself: r has no web (`unspill r`: `not reached: ... no globreg was made (5 references left at Color; a cheap
  symbol, GrgSpillCheapSyms)`), so r lives in its frame slot and the store is its definition. The original keeps r in
  edx and stores a conversion temp per arm: a globreg decision before Color, no flow site.

**FgEarlyTailDup is not the copy these rows need, and has no 20-byte limit [C].** It runs once per function at
dop2_GlobalRegAlloc (before allocation) on one block: the block lexically before the exit block. That block is
duplicated into its predecessors when it holds 1 or 2 counted instructions (`cmp count, 2; jg`) and predecessors x
instructions <= 8 (13.10: `imul eax, ebp; cmp eax, 8`; 14.00: `(_Speed + 1) * 4`), and nothing at /O1 or below. Both
tests are size heuristics, so a directive would be legal, but only for that block; traced on M&B 0x4fc820 and
0x518d70 (`-H @FgEarlyTailDup@4 -H 1074f9ae=ebp`, 13.10.3052) the call returns without counting: no candidate, a
directive would never be reached, so none is built. The 20-byte limit is FgCodeMotion pass 2's (`codemotion on`
forces it; legal). It copies the code at L up to the first branch or return, so on 0x4fc820 `codemotion L95 on`
copies the whole 21-byte join (the `i = 0` and the loop test too). The original instead has `xor eax,eax; lea eax,
[eax+eax*2]; mov [esp+0x1c],eax; jmp` in the zero arm and `sar eax,4; lea eax,[eax+eax*2]; mov [esp+0x1c],eax` falling
into the loop: the multiply was in each arm before allocation (the zero arm's `lea` of a known 0 is unfolded), and
FgTryTailMerge did not merge the two tails back because their last instruction is an esp store (`_FCantMergeStackRef`).
Not a flow choice. 0x518d70's per-branch inner loop body is not FgEarlyTailDup's either (open: the pass that
duplicates it; `c2trace.py il --diff` between the passes).

**Derive cost: candidates ranked, a compile and a time cap.** `--derive ...,flow` scores the given lines on the
`flowlog` compile itself (one compile fewer), ranks the candidate flips by the distance, in instructions of our
listing, from the jump(s) of the site (the source lines L<a>[,L<b>] past the function's base line, the line before a
`{` alone on the first commented line) to the nearest instruction bdiff's alignment leaves unmatched or differing,
and tries them nearest first (ties in flow_candidates' order: tail and copy flips first). `--flow-cap N` (default 24)
bounds the trial compiles and `--flow-time SEC` stops starting trials after SEC seconds; what is not tried is listed
with its distance (`# flow: K candidate(s) not tried (stopped at the cap of 24 compiles; ...), nearest first: ...`).
Each trial line says how far its site is (`17 from a difference`). M&B 0x4556d0 (4870 sites, 150 candidates, `--derive flow --flow-time 900`, 13.10.3052 in local wine): 25
compiles in 683 s, the 24 nearest tried (distances 9 to 285 instructions: `codemotion L517 on` first, at the `or
eax,-1` difference), none closer than 13 / 6; the 126 left are listed (the farthest tail pairs, 375 away). The
original's `or eax,-1` in the entry block is no flow site (above).

**Order chains across flow flips (the bug of 0x494e40).** An order / hold line names region R (the R-th SchSchedGraph
call) and lex numbers of one compile. A flow flip adds or removes scheduling regions, so after `headmerge L19 off`
was kept in a later round the round-1 chain `order 46 11 < 12 < 15 < 13` named other instructions (0 of 3 pairs), and
the order derive skipped region 46 because a chain for it was given. Now the flow derive takes the chains apart from
the other lines: a trial whose chain regions issue another number of nodes than before is compiled with c2sched's
hooks with and without the flip, each chain's region is found again by its instructions (the multiset of node texts,
the nearest region number among equal ones) and each node by its text and rank, the trial is scored again with the
chains renamed, and a kept flip keeps the renamed chains (`#   order 46 11 < 12 < 15 < 13 -> order 47 ...   (the flow
lines' regions)`). A chain whose instructions no region of the new compile has is dropped (`dropped: ...`), so the
order derive after it derives that region afresh. 0x494e40: round 1 (every kind) 82 / 26 -> 31 / 11 with `headmerge
L35 off`, `order 46 11 < 12 < 15 < 13` applied; the round-1 lines plus `headmerge L19 off` forced: r46 REFUSED (0 of
3, `missing`), r18 issues 12 nodes instead of 7, 42 / 15. Round 2 (`scratch,flow,order` on the round-1 file): the
L19 trial is now seen to move the regions and scored again with the chains renamed, 42 / 15 -> 39 / 14 (still not
kept: un-hoists the first loop's `fild`, which the original hoists); 4 more trials (L68, L84, the L21,L23 and L37,L39
merges with copies off) were renamed and scored again; the round ends at 31 / 11 with its own chains applied. Also fixed: `--write-directives` lost every flow line
when another line was dropped as dead (the rewrite wrote only the other kinds): M&B's round-2 input of 0x494e40 had
no `headmerge L35 off`.

### FgDoCommonTailMerge on 17.00: what decides a tail merge (2026-12-18)

Read from the decompiled function (MSVC-2012-Decomp `src/fgopt/commonTail.cpp`, the x64-target c2 at 0x100b4e10, open
88%) and checked against the x86-target c2 that `--c2 17.00-x86` runs (0x50e4f300, the same source with the x86
opcodes and a 5-argument length routine where x64 calls `csize`) **[C: code read]**. il_fg.md 7.2 has the 14.00 /
15.00 reading; 17.00 is the same algorithm with the differences marked below. The caller is
`FgTryCommonTailMerge(FUNC, label)` (x64 0x100b4d10), run by FgDoLateFlowOpts mode 2 over the final machine code,
after register allocation.

**Which blocks.** Only code ending in an unconditional jump to a label: for one label, FgTryCommonTailMerge marks each
reference that is a BRANCH tuple with no condition setters and an unconditional opcode (pass 0 at ref +0x18, credit
+0x24 of the jump cleared); every other reference (jcc, switch table) gets -1 and takes no part. Nothing runs while
the profile is being collected (TLS +0x1073c == 1). Then: A = the first live reference in the label's list, B = each
later one not yet tried against this A, `FgDoCommonTailMerge(f, J1 = B, J2 = A, pass, &swapped)`. After a merge that
swapped the roles the scan starts again from the list's head; when A's round ends, A is marked -1 and the next live
reference becomes A. The reference list is in the order the jumps were made or retargeted (il_fg.md 7.2).

Checked against the decompiled source (MSVC-2012-Decomp PR #122, `src/fgopt/tailtry.cpp`: FgTryCommonTailMerge
0x100b4d10, open 91%; FgTailMergeWithoutCheck 0x10197990, open 87%; x86-target c2 0x50e4f1d0 and 0x50e4f080, the same
code) **[C: source]**. All of the above holds. Details the account left out:
- "Unconditional" is: kind 0x11, no condition setters (+0x3c x64, +0x38 x86), opcode not 0x54d and not in 0x5bc ..
  0x71c except 0x627, 0x63f, 0x6ae, 0x6af (x86: not 0x57e and not in 0x5ee .. 0x74e except 0x659, 0x671, 0x6e0,
  0x6e1). FgTailMergeWithoutCheck uses the same test.
- `pass` is a counter: it goes up by one for each A, a swap restart included, and B is tried when its mark is below
  it (unsigned, so -1 never is). A B tried against an earlier A is therefore tried again against each new A.
- After a merge without a swap the B scan starts again at A's successor, not at the next B: the merged B has left the
  list (retargeted to the new label in front of A's copy) and the Bs already tried carry this pass, so in effect the
  scan goes on. After every merge `FgRemoveDeadRelocatedLabels()` runs if the label still has references.
- The result is 1 when any pair merged.
- The list really is in creation order: `Tuple::AddToBranchList` (0x10048b60) appends at the tail (the head's +0x14
  holds the tail), and `ReplaceBranchTarget` removes the jump from the old label's list and appends it to the new one.
- x86 only: after each pair, merged or not, two TLS words (+0x112a4, +0x112a8) are cleared: 14.00's
  `FCantMergeStackRef = 0`. The x64-target DLL has no such reset.

**The credit seeds the whole round.** With credit 0 a pair merges by the size rule only when its own bytes exceed
the limit (with FgTailMergeWithoutCheck's exits aside). Since A's credit becomes the limit after the first such merge
and is never lowered, a round against one A has one or two *seed* pairs whose own bytes are over 20, and every later
pair of one instruction or more rides on it. In LgoEvaluateZero against L400 the seeds are L395,L400 (the first pair
visited, 21 bytes) and L84,L400 (21); L149, L159, L258 have exactly 20 bytes of their own (`size 20 limit 20` when the
seeds are off) and the two-instruction ones 12. `tailmerge ... L395,L400 off` and `L84,L400 off` alone take out every
merge into L400 (the same code as all twelve lines off), so the twelve L400 sites are one decision, not twelve.

**Refused before the walk.** Either jump with flag 8 (tuple +0xd, x64: a stack reference that cannot move; x86 only
logs it and refuses when both jumps are opcode 0x579), or an opcode outside 1 .. 0x4f4 (x64; 1 .. 0x525 on x86). An exit
goto is opcode 0x54e (x64) and takes part.

**What "same tail" means.** Walk back from both jumps together through `prev` (+0x18). Labels and OPUSERLABEL
pseudo-ops are skipped on each side, except an EH label (label symbol +0x47 bit 3), which stops the walk there and
refuses the pair after it. On J1's side, skipping the jumps' own label sets `swapped = 1`; on J2's side the code tests
J1's tuple against the label (a slip in c2's source, kept by the decompile) and sets `swapped = 2`. The walk stops at
the first of:
1. J1's walk reaching J2, or J2's reaching J1;
2. after at least one match, an unconditional transfer on J1's side (RETURN, an unconditional BRANCH, a SWITCH): that
   point is remembered as the **whole-block point**;
3. (x64) an exit goto on either side in a function with FUNC +0xe4 bit 0x800000;
4. `FgMdInstrsMatch(t1, t2)` false: same opcode, same operands, same physical registers, same call target symbol.
   Conditional branches are compared like any instruction (same condition, same target) and do not stop the walk.
Each match counts one (x86: opcode 0x575 is matched but not counted). The first call or conditional branch on J1's
side, met after labels were crossed on both sides, makes it relocate those labels at once
(`FgRelocateLabelsForMerge(..., 0)`). x64 only: under the speed flag, outside the various EH / unwind function kinds
(FUNC +0xe4, +0xe8, +0x5c, +0xac) a matched opcode 0x7e, 0x141 or 0x80 .. 0x82 marks the tail, and a marked tail is
refused unless `sub_10178a20(J1, J2, matches)` (both prev chains end within `matches` steps), which in practice
refuses it.

**Limits, in order.**
1. 0 matches: no merge (`*out = 0`).
2. Speed (TLS +0xdd08 x64, +0xdcfc x86) and exactly one match: refused when the instruction before J1 (that one match)
   is a conditional branch.
3. Accepted without a size test when `swapped != 1` and the function is compiled for size (/O1), or when
   `FgTailMergeWithoutCheck(t1, J1)` accepts; else, when `swapped != 2` and `FgTailMergeWithoutCheck(t2, J2)` accepts,
   accepted with the roles swapped (J2's copy goes). FgTailMergeWithoutCheck(t, J) accepts when t, the instruction
   where that side's walk stopped, is a RETURN or an unconditional branch (the tail is a whole block), or when t is an
   unflagged conditional branch to the label right after J and the code from J reaches OPEPILOGSTART (0x597 x64,
   0x5c8 x86) following at most 7 unconditional jumps with a label target (J itself included) and meeting no
   conditional branch or switch (source-checked: the walk follows each jump's target label and goes on with the
   tuple after it; a jump whose target is not a label, an eighth jump, a jcc or a switch refuses; the end of the list
   refuses).
4. The size rule otherwise: `size` = encoded lengths (`csize`; x86 its 5-argument length routine, opcode 0x409 counts
   8) of the instructions from t1's next up to and including J1 itself, stopping once the running sum reaches the limit
   (Speed ? 20 : 2); plus `credit = max(J1 +0x24, J2 +0x24)` (unsigned short). **`size + credit > limit` merges the
   whole matched tail.** Otherwise it merges only from the whole-block point, if the walk met one, or not at all. On
   this path (and only on it) J2's credit becomes `min(size + credit + J2.credit, limit)`.
5. No profile limit inside the function: under the profile-use build (TLS +0x1073c == 2) it only calls `PogoFgFixMerge`
   before merging. Counts do not enter the decision.

**The credit makes later merges into the same A almost free.** Once one pair merged by the size rule, A's credit is the
limit, so every later B that matches A in a single instruction of one byte or more merges (size + 20 > 20). In
LgoEvaluateZero (/O2) the first pair against the loop's continue label matched 5 instructions (21 bytes); after it, 33
more jumps merged into that label with `walk 1, size 30` (the shared `call FbvSetBit` alone, its argument setup
differing). Those leave no trace in the final code: FgCodeMotion pass 2 copies the 10-byte join (`call FbvSetBit;
jmp`) straight back over each jump (`codemotion L<a> size 10 limit 20`). Turning all 33 off changed no byte. So for
the final code only the merges whose shared part is over 20 bytes count, and those are the ones to force.

**Which copy is kept.** J2 (A, the earlier reference) keeps its code; J1 (B) is retargeted to a label in front of A's
copy (`FindOrMakeAnAdjacentLabel(t2)`, `ReplaceBranchTarget(J1, ...)`) and B's copy is removed
(`RemoveRange(t1->next, J1)`). The roles swap (`*out = 1`, J2's copy removed) when J1's walk crossed the label
(`swapped == 1`) on the size-rule path, or when only the J2-side FgTailMergeWithoutCheck accepted. An exit goto that
was retargeted becomes a plain jmp (`MapOpcode(0x547)`) unless A's copy ends in a RETURN. Then dead code after the new
jump is removed when the stopping point t1 is an unconditional branch or a switch.

**What a force line should key a site by.** The pair of jumps, as `tailmerge FUNC L<a>,L<b>[#k]` already does (the
two jumps' source lines, tuple +0x20, ascending; `#k` the k-th pair of those lines in c2's order). The label is implied
(both jumps go to it) and need not be in the key. Two cautions for a derive or a hand-written line: a flip changes the
credit of A for every later pair of the same round (an `off` on a size-rule merge leaves A's credit at 0, so later
one-instruction pairs are then refused too), so flip in c2's order and re-log after each kept flip; and a `walk 1`
site whose `size` is 30 merges by credit, not by its own bytes.

**Where the hooks sit** (x64-target c2 0x100b4e10 / x86-target c2 0x50e4f300):
- `off` for one site: the walk's end, where every stop joins and the match count is read (0x100b4fb0, `[ebp-8]` /
  0x50e4f412, ecx; `force.flow.walk` uses 0x50e4f42c, `test ecx, ecx`): match count 0 returns with no merge.
- `on` for a site the size rule refused: the size compare (0x100b5155 `cmp ebx, eax; jg` / 0x50e4f5a4): total set to
  limit + 1 (`force.flow.size`). It cannot override steps 1 and 2, an EH label, or the x64 marked tail; a merge
  that FgTailMergeWithoutCheck accepts never reaches it.
- Finer points if they are needed: the two FgTailMergeWithoutCheck calls (0x100b50c8, 0x100b50e0 / 0x50e4f4f8,
  0x50e4f513) decide a merge with no size test and the swap; the credit store (0x100b52f7 / 0x50e4f5f3,
  `mov word ptr [ecx+0x24], ax`) is where a `credit` directive would go to cut a cascade without touching the pair
  itself.

- The pair order is FgTryCommonTailMerge's (x64-target 0x100b4d10 / x86-target 0x50e4f1d0) and needs no hook of its
  own: the `tail` entry hook at 0x50e4f300 sees every pair in visit order (flowlog order is visit order). Its points,
  should a directive ever need them: the call (0x100b4dc3 / 0x50e4f283; ecx FUNC, edx J1 = B, stack J2 = A, pass,
  &swapped), the result test (0x100b4dc8 / 0x50e4f288), the candidate mark and credit clear (0x100b4d9b /
  0x50e4f258, a jump left out of every pair of the label: store -1 instead, as at 0x100b4d57 / 0x50e4f214), A's round
  end (0x100b4dd7 / 0x50e4f2a8) and the restart after a swap (0x100b4e00 / 0x50e4f2e5).

These points were already hooked on 17.00-x86 (`tail`, `walk`, `size` in tools/c2builds/17.00.61030-x86.json). On
LgoEvaluateZero `flowlog:` printed no tail site only because the site table was full of copyprop sites (see the cap
above); with the cap per kind it lists 355 tailmerge pairs, 39 merged by the size rule (34 of them into the loop's
continue label).

**LgoEvaluateZero, ours against the original.** FbvSetBit calls: 246 in the original, 238 in our /O2 compile. Runs
of FbvSetBit calls with only argument setup between them (KILL4 is four calls): original 91 single, 42 pairs, 5
triples, 14 quadruples; ours 87, 39, 11, 10. With the flowlog of the fixed DLL, the merges that survive FgCodeMotion
are the 15 size-rule merges whose shared part is more than one call: L149,L400 and L159,L400 (11 instructions each),
L258,L400 (10), L84,L400 and L395,L400 (5), L183, L243, L251, L264, L270, L393 and L88 against L400 (2 each),
L165,L170 (23), L211,L231 (19); L205,L225 was not reached once the others were off. Forced off together
(`tailmerge ?LgoEvaluateZero@@YIXPAUtagBLOCK@@PAUtagBlkInfo@@PAUtagBV@@@Z L<a>,L<b> off`, through prove_layout
`--force`), our build has **246** FbvSetBit calls, the original's number; runs 88 / 42 / 10 / 11. Lines are the jumps'
source lines relative to the function's first line in the lgo-evaluatezero branch's evaluatezero.cpp.

**Which of them the original performs (2026-12-18).** Because of the seeds (above), the 14 lines are four decisions:
the L400 round (on when L395,L400 or L84,L400 merges), L165,L170 and L211,L231 (L205,L225 is never reached as a
size-rule merge). All 16 combinations were compiled (`tailmerge ... off` through c2force17, /O2, nothing else forced):

| L400 round | L165,L170 | L211,L231 | calls | runs 1/2/3/4 | runs following jmps 1/2/3/4/5 |
|---|---|---|---|---|---|
| on (stock) | on | on | 238 | 87 / 39 / 11 / 10 | 50 / 27 / 11 / 23 / 2 |
| on | off | off | 239 | 87 / 39 / 10 / 11 | 50 / 27 / 11 / 23 / 2 |
| one seed only | any | any | 240-241 | 87 / 40 / 10-11 / 10-11 | 50 / 28 / 11 / 23 / 2 |
| off | on | on or off | 245 | 88 / 42 / 11 / 10 | 51 / 27 / 11 / 25 / 2 |
| off | off | on or off | **246** | 88 / 42 / 10 / 11 | 51 / 27 / 11 / 25 / 2 |
| original | | | **246** | 91 / 42 / 5 / 14 | 50 / 27 / 10 / 26 / 2 |

Only the L400 round off with L165,L170 off gives the original's 246 calls, and it is also the nearest by every
count. So the original most likely performs **none** of the twelve L400 merges (neither seed's own tail is over 20
bytes there, or it does not match) and not L165,L170; L211,L231 changes no FbvSetBit count, so these measures cannot
tell. The run counts that still differ are not tail merges: counted along unconditional jumps (a run goes on through
a `jmp` to the next call) ours and the original are 51/27/11/25/2 against 50/27/10/26/2, so most of the
91/42/5/14 against 88/42/10/11 difference is block order (the profile's layout puts jumps between calls of one KILL4),
and the one quadruple the original has where ours has a triple and a single is a different cause, not one of these
sites. Next: compare the two seed tails (L395, L84: 5 instructions, 21 bytes) with the original's code at the same
place; a one-byte-shorter encoding there would explain the whole round.

## Copy propagation and CSE: `copyprop FUNC L<a>[#k] off`, `cse FUNC L<a>[#k] off` (T40 M1, 2026-12-14)

```sh
# every copy-propagation and CSE site GlobalOptimize met in F (with the flow sites), nothing forced
uv run tools/c2force.py SRC --func F --force flowlog: -- FLAGS
# recompute the expression on line 3 instead of reusing the available temp; check the program
uv run tools/c2force.py tests/data/c2force/opt.c --func cse --force cse:L3=off --run tests/data/c2force/optdrv.c -- /O2 /MD /Gy
# keep the copy the instruction on line 4 would read through (no copy value there)
uv run tools/c2force.py tests/data/c2force/opt.c --func copy --force copyprop:L4#1=off -- /O2 /MD /Gy
```

Two GlobalOptimize decisions (opt.md 4), read in the decompiled c2 (src/c2/globopt.c), as skippable function entries
of the flow kind (the same mechanism, site names and `flowlog` lines as "Flow" below):

| kind | point (14.00) | `off` | always legal because |
|---|---|---|---|
| `cse` | GoptCantCse 10b518f0 (tuple in esi: LTCG's convention; `ret`) | GoptCantCse says 1: GoptCommonSubExpression keeps the recomputation instead of deleting it | it is c2's own path for a tuple with side effects: the expression is computed again, with the same operands, where it already was in the source. GoptCantCse is only asked after GoptIsSymAvail said the temp is available, so every logged site is a real CSE candidate (`call 0` = CSE'd) |
| `copyprop` | GoptFindCopyValue 10b526e0 (the use instruction and the leaf on the stack; `ret 8`) | no copy value: GoptCopyPropagation leaves the leaf as it is | the leaf still holds the copied value; not substituting it is what c2 does wherever it finds no value. A site is the use instruction's line; `call X` nonzero = a value was found |

Only `off` exists: `on` (CSE or propagate where c2 did not) needs c2's availability and legality tests and is refused.
The derive (`--derive ...,flow`) tries `cse SITE off` where GoptCantCse returned 0 and `copyprop SITE off` where
GoptFindCopyValue returned a value, one trial compile each, with the other flow candidates.

Validation (14.00, tests/data/c2force/opt.c, optdrv.c): `cse:L3=off` gives 11 -> 15 instructions (the second
`a * b` recomputed), outputs EQUAL over 20 lines. `copyprop` off at each of the three sites that found a value: bdiff
0, outputs EQUAL. In small functions Color coalesces the copy anyway; the knob shows where keeping the copy changes
register pressure (T35's M&B rows 0x4bba90, 0x4bd4d0: not yet re-run). Only 14.00 has the points so far
(15.00, 13.10: T40).

## Callee conventions under /LTCG: `conv CALLEE [pK=REG ...] [dead=K[,K...]]` (T41, 2026-12-14)

Under /LTCG c2 gives a function nothing outside the program reaches its own convention, decided when the callee is
compiled and recorded in the callee's SSR: `MdmFlexParams` / `MdmAllocateFlexParam` write +0xb4 (bit 0 valid, then
3 bits per parameter: an index into `MdmFlexParamMap` = eax ecx edx esi edi ebp ebx), `MscSetDeadParamMap` writes
+0xbc (bit 0 valid, bit k+1 set = parameter k used). Callers read them behind attr & 0x4000 ("has a body"):
`MscRemoveDeadArguments` deletes dead arguments, `MdmAlloRegParams` loads register arguments into their registers
(docs/c2/ltcg.md 2.2, 2.3). In a one-module `tools/ltcg.py` build a callee from another module has no body there,
so every call to it is standard, and its caller differs from the original however right its C is.

`conv` writes the original's convention for CALLEE at every call in the function being compiled: pK=REG puts the
K-th parameter (counted after the dead ones are removed: c2's numbering) in REG; dead=K (declared numbering) marks
parameter K unused, so callers drop the argument. tools/ltcgconv.py reads which registers a callee takes off the
original; which parameter is which comes from the call sites (or the callee's 15.00 signature, tools/c2sigs.py).

How: a hook at `MscRemoveDeadArguments`' entry (10b98da0, 14.00) points each matching call's target leaf at a
private full-size copy of the callee's record with the fields set and attr | 0x4000; a hook at `EncProcessSymbols`'
entry (10b23a50) points them back and frees the copies before the function's symbols are encoded. The record itself
is not written: an external callee's record is short (+0xb4 and +0xbc are past its end; writing them broke c2's heap),
and left with 0x4000 the callee is emitted as defined here (LNK1000).

Run on an LTCG build (the traced toolchain, locally):

    uv run tools/c2trace.py ltcgcfg /tmp/conv.cfg
    VS8_ROOT=$PWD/work/toolchain/vs2005-trace C2_BOX=0 MSVC_REMOTE=0 CCACHE=refresh \
      C2TRACE_CFG='Z:\tmp\conv.cfg' C2FORCE='Z:\path\to\directives' C2TRACE_LOG='Z:\tmp\trace.log' \
      python3 tools/ltcg.py c2.dll src/c2/color.c --all-internal --tag conv

The log says `# c2force N applied conv CALLEE b4=.. bc=..` once per directive.

First result (2026-12-14): c2's SpillOrDefer (color.c) was 10 bytes off in every build, all of it at two calls:
`InsertByBenefit` (same module) ignores its first parameter, so the original passes nothing for it; `SbvGetOrAddNode`
(bitvect.c) takes its arguments in eax and ecx. With `conv @InsertByBenefit@8 dead=0 p0=edx` the extra
`xor ecx, ecx` went (4 bytes left); with `conv @SbvGetOrAddNode@8 p0=eax p1=ecx` the registers were right but loaded
in the other order, which showed the draft's prototype had its parameters swapped: 15.00's PDB has
`SbvGetOrAddNode(SBV*, unsigned long)`. With the prototype fixed and `p0=ecx p1=eax`, SpillOrDefer MATCHes (the
module 11 of 59, from 10; none lost). A match through `conv` is a match with callee conventions forced: it shows the
function's C is right and puts what is left in the callees.

## Deriving under /LTCG: `--ltcg` (T41, 2026-12-14)

c2.dll was built with /LTCG: most of its functions have custom conventions (parameters in registers, dead
parameters dropped, other callee-saved sets), and so do the calls into them. A plain /c compile of our source has
the standard conventions, so its code is shaped differently and a derive against the original stalls on that
difference (NoOverlappingEnregisterableSyms: STUCK). `--ltcg` derives against the code /LTCG makes:

```
uv run tools/c2force.py src/c2/fppeeps.c --func @CheckFPStack@4 --asm-vs ORIG.s --ltcg [--ltcg-conv work/conv/fppeeps.force] -- /MD /Gy /Gr /TC
uv run tools/c2fltcg.py derive ROWS.tsv [--max-aligned 30] [--jobs 2]     # many functions (c2judge.py rows)
```

Every traced compile (c2trace.run_trace with C2TRACE_LTCG=1, tools/c2fltcg.py) is then a link: the source's /GL
object, wrapped with its stand-in callers the way `tools/ltcg.py --all-internal` builds it, is compiled once and
cached (work/ltcg/c2f_<key>/, keyed by the source, its headers and the flags), and each trial relinks it /LTCG with
the traced c2 and the trial's directives (C2TRACE_* and C2FORCE reach c2.dll inside link.exe as inside cl.exe). A
link writes no listing, so c2fltcg writes one from the probe DLL and its map: /FAsc lines, branch targets as `$LN`
labels, a relocated field or a call as the symbol's name (so tsweep masks it as a relocation, as in a real listing),
a jmp over alignment padding as one `npad`. Checked against tools/ltcg.py's own byte compare: bdiff is 0 exactly for
its MATCH rows (lur 141 of 141, tuple 203 of 203). `--ltcg` implies `--cheap full` (a cheap unit is not built the
/LTCG way). `--ltcg-conv FILE` adds `conv` lines (convsearch.py's) to every compile. Functions that only call
custom-convention functions need nothing more: the whole module is built the /LTCG way.

A source of another project. The stand-in callers (the link's roots) are planned from the original image's callers
of each function the source defines (`C2TRACE_LTCG_BIN`, default c2.dll). A source none of whose functions is in
that image has no root: linked /OPT:REF it would keep nothing, c2 would compile no function, and the run would end
`no function matching ... was register-allocated` (for any function, static or not). c2fltcg then links with
/OPT:NOREF and every function internal, as `tools/c2ltcg.py` does without `--export`, and says so once on stderr
(`c2fltcg: no function of X.cpp is a function of c2.dll: linked with /OPT:NOREF, every function internal`). A
`static` function keeps its decorated name in the trace log and in the map's static symbols, also with a single
caller (the out-of-line copy is kept beside the inlined one), so `--func` finds it as in a plain compile. What this
link cannot know is the convention the original's callers gave the function: every caller c2 sees is in the unit,
so its convention is whatever those calls allow (not checked against any original here: compare the entry code with
the original's first). Add stand-in callers to the unit, or give the callee conventions with `--ltcg-conv FILE` (`conv` lines; read them off
the original with `ltcgstub.py callees EXE VA`).

tools/c2fltcg.py is the c2force mode; tools/c2ltcg.py is the older wrapper for the report tools (its listing keeps
addresses as numbers).

## Inline decisions: `inline FUNC PATH yes|no` (Mount & Blade request, 2026-12-02)

```sh
# the sites c2's inliner weighs in F, numbered as a line names them (nothing forced)
uv run tools/c2force.py SRC --func F --force inlinelog: -- FLAGS
# keep the second call of add1 in two a call; inline big into callbig although the cost model says no; check the run
uv run tools/c2force.py tests/data/c2force/inline.c --func two --force 'inline:add1#2=no' \
    --force 'inline:_callbig,big=yes' --run tests/data/c2force/inlinedrv.c -- /O2 /MT /Gy
# a site inside inlined copies: the chain of enclosing sites (M&B 0x419e90)
inline ??1resmgr@@QAE@XZ ??_Glod_mesh@rgl@@QAEPAXI@Z#1/??1lod_mesh@rgl@@QAE@XZ#1/??_I@YGXPAXIHP6EX0@Z@Z#1/??1mesh_list@rgl@@QAE@XZ#1 no
# derived from the original's listing (the default --derive runs it first)
uv run tools/c2force.py SRC --func F --asm-vs orig.s --write-directives F.c2force -- FLAGS
```

c2's inliner (inline.md) decides per call site whether the callee's IL is copied into the caller. That happens in
the caller's own compile (`dop2_InitialOptsAndSetup` -> `Inline`), before Globopt, so it changes everything after it:
every other kind's names (temps, webs, frame elements, lex numbers, flow sites) are those of the compile the inline
lines give. Each line is one of c2's own choices at that site:

- **`no`**: the call stays a call. Always legal: a call computes what the inlined copy computes. It applies to
  `__forceinline` callees too (`fi` in the probe): the call is correct code, since c2 compiles every function c1xx
  sends it out of line, an inline or `__forceinline` one included (inline.md rule 15; `_fi PROC` is in the forced
  listing and the program runs equal); a callee whose body is in no object of the link would fail to link, never
  run wrong.
- **`yes`**: only the cost model is overridden. The answer of `InlCallGraphDecision` (ICGD: size, benefits, the
  bloat term, `c > 450`, the catch-handler and zero-weight tests, `v < 74`, InlBadCandidate) becomes 1; every test c2
  makes outside it still applies, and a site one of them stops is **refused** with the test:

  | refusal | what kept the call (inline.md) |
  |---|---|
  | `not a candidate` | InlCallTupleIsCandidate never passed the call to the inliner: no site is logged. A callee with `try` / `__try`, varargs, `__declspec(noinline)`, its address taken, self-recursion, a class returned by value with a destructor, unwind state into a caller without EH state, an indirect or virtual call. Reported for a `yes` whose callee our listing calls directly; otherwise `not reached` |
  | `depth` | ShouldInlineCallTuple rejected it before the cost model: the site's depth above its limit (`#pragma inline_depth`; probe `deep`, `inline_depth(0)`) or the recursion limit (17.00: also a dllimport callee c2 cannot inline) |
  | `il-path` | the callee is not compiled yet (a call-graph back edge, inline.md rule 7): c2 decides on its IL size and, on that path's accept, a dllimport test; neither is forced (a limit of this kind, not a claim that the site is illegal). 17.00: also a callee whose bottom-up information this worker thread may not read deterministically (probe `odd` of inline64.c) |
  | `budget` | 17.00 only: SICT had the callee's node, then refused before the cost model because the caller's IL is past c2's inlining budget (`[TLS+0xeadc] > 0x11170`) |
  | `later` | ICGD said yes (or was forced to), then GetCandidateInsertionPoint / GetInlinee / ShouldInlineInlinee / InlineInlinee kept the call: an `_alloca` callee (probe `al`), the callee's frame size, the IL budget |

  Why ICGD is the line: everything in it weighs code size against speed (c2 inlines the same callee at a cheaper
  site, and `__forceinline` skips all of it, inline.md rule 5); everything outside it is about whether the copy can
  be made at all.

**Sites and numbering.** A site is one ShouldInlineCallTuple call: the inliner weighing one direct call, at depth D
(1: the call is in FUNC's own IL; D: inside a copy inlined at depth D-1). `CALLEE#k` is the k-th site of CALLEE
among the sites with the same chain of enclosing sites, in the order c2 weighs them: its IL order (the source order of
the calls; several in one statement in the order c1xx emits them), each inlined site's own sites right after it
(inline.md "Forcing one site"). PATH is that chain, `A#i/B#j/CALLEE#k`. So the numbers depend on nothing a line
forces: a `no` on `inner#1` removes `inner#1/add1#1` from the compile but leaves `inner#2/add1#1` its name. A PATH of
one name without `#k` (`inline F add1 no`) is a plain line: every site of that callee at any depth; any other PATH
names one chain of exactly its length. For a site the first line with a `#k` or a chain decides, else the first
plain line (the `#k` rule of the other kinds). Names are c2's decorated names (`_f` for C; `f` matches `_f`); FUNC is
the function being compiled, as for every kind, and may be another function than `--func` (`--force
inline:CALLER,PATH=yes|no`; without CALLER it is --func's). Limits: FUNC and each callee name 4096 characters, PATH
16383 and 32 sites, depth 64, 8192 distinct (chain, callee) pairs a function, 512 inline lines; a line past one is
`bad`, never cut. `--force inlinelog:` (`inlinelog FUNC`) prints the sites and their numbers without forcing
anything; `c2inline.py` (13.10) prints the same name on each row.

**The report** (one line per directive; `# c2force N applied|same|refused FUNC inline SITE yes|no: why` per site in
the log, `# c2force inline-site FUNC SEQ PATH depth D limit L line N cost yes|no|- sict 0|1 -> inline|call` per site
weighed):

```text
  inline add1#2                               no  applied  1 site(s): _add1#2 (c2 inlines it (the cost model said yes), kept a call)
  inline big                                  yes applied  1 site(s): _big#1 (inlined (the cost model said no))
  inline al                                   yes REFUSED  _al#1: later: a test after the cost model kept the call (...)
  inline inner                                yes REFUSED  _inner#1: depth: rejected before the cost model (depth 1, limit 0: ...)
  inline va                                   yes REFUSED  not a candidate: c2 never weighed a call to va in _callva: ...
  inline fi                                   no  applied  1 site(s): _fi#1 (c2 inlines it (before the cost model: __forceinline), kept a call)
  inline inner#2/add1                         no  applied  1 site(s): _inner#2/_add1#1 (c2 inlines it (...), kept a call)
```

`same` (c2's own choice at every site the line reached), `refused` and `not reached` lines are left out of
`--write-directives` as `# SAME:` / `# REFUSED:` / `# NOT REACHED:` comments with the reason, so a check that
requires every line applied (M&B c2force_chk) passes on the written file. "Unforced" in the report (the listing
comparison, `--run`, the return-value review) is stock c2: with inline lines, c2force compiles the function once
without them first.

**How [C].** Four entry hooks per build (table key `force.inline`: `top`, `sict`, `icgd`, `cc`, and `cand`, `node`,
`nfl`; 17.00 also `layout`, `nodeat`, `nodeloc`), all four or none, added only to a compile whose directive file has an
inline line:

| build | Inline (`top`) | ShouldInlineCallTuple (`sict`, CANDIDATES in) | InlCallGraphDecision | ConsiderCandidate | callee node / flags |
|---|---|---|---|---|---|
| 13.10.3052 | 1077a716 | 1078e0c2 (eax) | 1078e318 | 1078e157 | SYM+0x99 / +0x69 |
| 13.10.3077 | 107724b7 | 1078cf54 (eax) | 1078d1aa | 1078cfe9 | SYM+0x99 / +0x69 |
| 14.00.50727.762 | 10b69110 | 10b69e90 (edi) | 10b6a040 | 10b69860 | SYM+0x88 / +0x50 |
| 15.00.30729.1 | 510b00d0 | 510b0f20 (edi) | 510b10d0 | 510b0830 | SYM+0x88 / +0x50 |
| 17.00.61030-x64 | 100969c0 | 1010bc30 (ecx) | 1010af70 | 1010b9a0 | ebx at the probe 1010bd2a (SYM+0x58) |

At Inline's entry the DLL takes the function's name (`_CurFunc` names the inlinee while a copy is made, so it cannot
be read later) and starts the numbering afresh. ConsiderCandidate's entry opens a site; SICT's entry names it (the
callee: the call tuple at CANDIDATES+4, its leaf at +0x28, the SYM at leaf+0x18 for a leaf of kind 4, else through
leaf+0x18 -> +8 -> +0; the depth and limit: stack arguments 2 and 3) and finds its line. Exit frames (the flow
points' mechanism) read and change the answers: ICGD's return becomes 1 for `yes`, SICT's becomes 0 for `no`, and
ConsiderCandidate's return (1: inlined) gives the outcome and the report line. Nothing is skipped: each function runs
as c2 runs it, and only a return value changes, to the other answer c2 itself gives there. `--hookchk` checks each
build: the four entries are the index's functions of those names, SICT reads `[cand+4]`, then `+0x28` and `cmp byte
[..+8], 4` within its first 16 instructions, reads the node and flags offsets and calls ICGD, ConsiderCandidate calls
SICT, and nothing branches into the displaced bytes. A traced compile with c2inline's hooks on these entries turns the
inline lines off (`overlap a traced hook`).

**cl 17.00 x64 [C]** (inline.md "cl 17.00 x64"). SICT is `__fastcall` with another layout, given by the table's
`layout` (callee leaf at tuple+0x30, its kind byte at +0xc, the SYM at leaf+0x24, else [[leaf+0x24]+0xc]+4; depth and
limit in stack words 1 and 2; the x86 defaults are 0x28, 8, 0x18, 0x18 / 8 / 0, words 2 and 3). The x86 test of a
ready node (SYM flags) does not hold there: 17.00 uses a callee's call-graph node only when its worker thread may read
the callee's bottom-up information deterministically. So a fifth point, a probe at SICT's `test ebx, ebx` (1010bd2a,
after the depth and dllimport tests, before the budget test and ICGD; `nodeat`, `nodeloc`), reads the node SICT goes on
with; a `yes` that SICT refused before ICGD is then `depth` (the probe not reached), `il-path` (node 0) or `budget` (a
node and no cost model). The probe displaces `test ebx, ebx; je rel8; cmp ...` (the DLL re-encodes the `je`). c2
compiles functions on 4 worker threads, so the DLL's inline state (the function's name, the site numbering, the open
sites) is per thread: one block per thread ordinal, allocated on the thread's first Inline (the x86 builds have one);
each function is inlined on one thread, so its numbering is the single-threaded one. Two uncached forced compiles of
one directive file give the same code (inline64.c, 15 code sections). `--hookchk 17.00` also checks the layout's
reads in SICT and that `nodeat` is a `test NODE, NODE; je` reached from SICT's entry with ICGD's call after it.

**Order and stage interactions.**
- **Top-down decisions inside one compile.** Inlining a site adds its body's sites (weighed at depth D+1, rule 6) and
  raises the caller's instruction count, the bloat term of every later site (inline.md "Reasons" 5); a `no` removes
  them. The numbering does not move, but a later site's cost-model numbers can, so a site c2 inlined beside a forced
  one may come out the other way: each compile's report says per site what happened (`applied` / `same`).
- **Bottom-up across functions.** c2 compiles callees first (rule 1) and the cost model weighs a callee's *compiled*
  size, which includes what was inlined into it. A line for another function G (`inline G X no`) changes G's own
  body and so the size every later caller weighs at its sites of G. It does not reach the copies of G already
  inlined elsewhere: a copy is G's IL from before its own inlining (rule 6), and its sites are re-decided in the
  caller's compile, named there by a PATH under the caller (`A#i/X#k`). That is why M&B 0x419e90's line names
  ~resmgr, not ~lod_mesh.
- **LTCG / PGO** (`PtInl*`, `PogoInline*`): not covered; the PGO branch inside SICT is not forced.

**The derive (`inline`, first in the default set).** With `--asm-vs`, before every other kind: the stock compile logs
every site, and rounds of trial compiles look for the lines. Candidates: from an alignment of our instructions with
the original's (calls matched as calls whatever the target, registers and numbers masked), a call only the original
makes asks for `no` on a site ours inlined, and a direct call only ours makes for `yes` on a site of that callee the
cost model kept a call. Calls often pair up across an inlined copy (0x426a30: the original's call to _Pop_heap_0
pairs with ours to _Adjust_heap inside the inlined _Pop_heap_0; 0x419e90: the original's ~mesh_list call with a
`delete` of ours), so when ours is longer the derive also tries plain `no` lines for the inlined callees that have a
body (3 or more instructions in their out-of-line copy in our listing), nearest the length difference first, and the
inlined depth-1 sites, largest callee first (`yes` lines for the kept calls when ours is shorter). Each round compiles
up to 8 candidates and keeps the one with the lowest (rdiff, bdiff) among those that do not move the call counts
further apart: a trial that does is out whatever the rest says (a `no` on a tiny iterator accessor lowered bdiff 92
-> 82 on 0x426a30 with two calls more), but fewer calls apart is no merit of its own (0x419e90: `??_Glod_mesh no`
brought the counts to 19 / 19 by accident with rdiff 37, `??1mesh_list no` left them 2 apart with rdiff 21: the
source's other difference adds calls). rdiff (register-blind) comes before bdiff because the registers are derived
only after the inline lines (0x426a30's `_Pop_heap_0#1 no`: rdiff 26 -> 16 while bdiff rose 92 -> 127). At most 16
trial compiles. Then the inline lines go to every
later compile (`C2FORCE_MORE`, before the flow lines), the base is compiled again with them, the eligibility check
runs on that compile, and every other kind is derived on it. The written file has the inline lines first.
`--minimize` keeps them (they are not among the lines it tries: as the flow lines, they reach every compile). A later
round (`--rounds`, `--directives F --derive ...`) compiles the given inline lines, derives inline again on top of
them, and when that adds a line the given lines of the other kinds are dropped (their names belong to the compile
without it) and derived again on the new compile (`# the inline derive changed the inline lines ...`). The
return-value review and the rest of the report run on the forced compile as for every kind; the review's "unforced"
side is the compile with only the inline lines forced, since it asks whether a forced *pick* left a value at the
`ret` (callbig with big inlined ends with an inlined temporary in edx, which the stock call clobbers: compared with
stock it read as REVIEW). When the calls or branches still differ after the inline lines, the other kinds are not
derived, but the inline lines are forced, reported and written (`# NOT ELIGIBLE for the other kinds, with the inline
lines forced`; verdict STUCK, not exit 4).

**Validation (x64).** tests/probes/c2force64.py `c2force64_inline_tests` (tests/data/c2force/inline64.c, inlinedrv64.c;
inline.c's `big` is inlined by 17.00's cost model, inline64.c's 40-store one is not, and the back edge even -> odd
gives an IL-size site): every outcome below as on x86 plus `odd yes` REFUSED il-path; the forced object (two calls add1
once, callbig no call, callfi calls fi, nest calls add1 once); the run (80 lines EQUAL); the written file (4 lines, 4
`# REFUSED:`); two uncached forced compiles give the same code; the derive from a forced object's listing alone finds
`inline two add1#2 no` (3 trials) and `inline callbig big#1 yes` (2), both MATCH. two's MATCH needs the call review's
unforced side to be the inline-only compile: against stock (no call) the forced code's rdx at the add1 call read as
REVIEW.

**Validation.** tests/probes/c2force_inline.py (tests/data/c2force/inline.c, inlinedrv.c), identical on 13.10.3052,
13.10.3077, 14.00 and 15.00: the outcomes in the report above, the forced listing (two calls add1 once, callbig no
longer calls big, callfi calls fi, nest calls add1 once), the run (70 lines EQUAL), the written file (4 lines, 3
`# REFUSED:`), and the derive: from the bytes of a forced compile alone it finds `inline _two _add1#2 no` (3 trials:
#1, #2, the plain line; bdiff 6 -> 0) and `inline _callbig _big#1 yes`, both MATCH, kept by `--minimize`.

**Mount & Blade (cl 13.10.3052, `/O2 /MT /Gy /TP`, the module sources of their tree; aligned bdiff / rdiff of our
listing against the original's bytes, local wine).**

| row | stock | full derive, no inline (before) | the inline derive's line | inline line, the other kinds derived on it (after) |
|---|---|---|---|---|
| 0x419e90 resmgr::~resmgr | 258 / 58; calls 22 / 19, branches 30 / 24 | NOT ELIGIBLE (exit 4); with `--force-eligible`: 219 / 57 (3 reg / slot lines applied, 6 refused) | `inline ??1resmgr@@QAE@XZ ??1mesh_list@rgl@@QAE@XZ no` (the one ~mesh_list site, depth 4: `??_Glod_mesh#1/??1lod_mesh#1/??_I#1/??1mesh_list#1`) | 188 / 21 with the line alone (calls 21 / 19, branches 26 / 24: still not eligible); `--force-eligible`: the other kinds derived on it add nothing (5 refused, 2 partly), 188 / 21 |
| 0x426a30 std::_Sort (sort_range) | 92 / 26 | 44 / 22 (STUCK) | `inline ?sort_range@@... ??$_Pop_heap_0@...#1 no` (the depth-1 site: ours now calls _Pop_heap_0 as the original does, instead of inlining it and calling _Adjust_heap) | 127 / 16 with the line alone (branches 9 / 10: not eligible); `--force-eligible`: 4 reg lines and order chains on it, **31 / 9** (STUCK: 5 instructions on one side, registers) |

~resmgr: the line is what c2inline's v 73 against 74 asked for (inline.md, M&B's note: "no source shape adds 2 to
d'"), and it takes the aligned figure from 258 to 188 and rdiff from 58 to 21; what is left is the row's second,
independent difference (lane 10's per-type `delete[]` switch against the original's one virtual vector-deleting call:
3 calls and 2 branches more), which no choice of c2's changes. The derive's first round (8 trials, plain lines of the
callees by body size) also found `??_Glod_mesh@rgl@@QAEPAXI@Z no`, which brings the call counts to 19 / 19 by accident
(rdiff 37): kept by an earlier version of the score (call distance first), rejected by the final one (the calls may not
move apart; among the rest the lower rdiff). _Sort: the `no` loses one conditional branch (ours 9, the original 10),
so the original's `if (1 < last - first)` guard around the call, or the inlined pop_heap's own, is a source difference
left for M&B; with it, the register and order derive gets to 31 (from 44 without the line). The derive's earlier
version (bdiff first) had rejected this line (bdiff 92 -> 127 before the registers move) and kept a `no` on an
iterator `operator-` that lowered bdiff to 82 with two calls more: the reasons for the final score.

**Limits.**
- **cl 17.00 x64** (main64): inline lines are given as on x86 (`--force inline:...`, `inlinelog:`, a directive file),
  or derived first when nothing is given and there is an original (`--image` / `--asm-vs`; derive_inline64: the x86
  candidates, scored by (calls apart, x64metrics' shape, edits), no source lines); the registers, slots and colours
  are then derived on the compile with the inline lines (C2FORCE_MORE). `--derive KINDS` names which of `inline,reg,slot,colour`
  run (issue #13; a kind left out prints `# reg not derived`, an unknown kind stops the run); there is no
  `--minimize` / `--rounds`; a site's `line` is the call's line relative to the function as on x86.
- `yes` on an `il-path` site (a call-graph back edge) is refused: forcing it would mean entering SICT's IL-size path
  past its budget while keeping its dllimport test.
- A line changes only the function it names; a callee's out-of-line body changes the size its callers weigh (above).

## x64: the oracle ladder (`tools/c2ladder17.py`, 2026-12-18)

Which kind of decision explains each remaining difference of a near-miss, per 256-byte region of the original (R0 =
+0x0..+0xff, ..; `--region N`). It takes the oracle's directives (derived here from `--image`/`--va` or `--asm-vs`, or
`--directives FILE`) and compiles the source again with them added one class at a time:

```text
uv run tools/c2ladder17.py lifted.cpp --func FUN_<va> --image GAME.exe --va 0x<va> --size N -- /O2 /GS- /Gy
```

Measured on `tests/data/c2force/force64.cpp` against an original made by forcing `s` into rbx
(`tests/data/ladder17/sum64_rbx.s`):

```text
directives: 3 (reg 3)
edits per rung: stock 12  inline -  register 0  slot -

region offsets            stock register  class
R0     +0x0000-0x00ff       12        0  register
```

and on a 0x103-byte function whose original has one more statement in its second loop (`--region 128`, no directive
derived): R0 `register (not forced)` (12 rows differ in registers only, the knock-on), R1 `structural` (the loop:
`lea r, [r + r*4]` against `[r + r*2]` and the extra `xor`), R2 `exact`. Rows are aligned with registers and stack
offsets masked, so a register difference does not misalign the rows around it.

Rungs: `stock`, `inline` (+ inline lines), `register` (+ reg, colours, prio, spill, unspill, swap, scratch, sswap),
`slot` (+ slot). A region's class is the first rung with no edit left in it; still different on the last rung it is
`schedule` when it holds the same instructions as the original in another order, else `structural` (a source change:
shape, branch, block, frame). Between those two: `register (not forced)` / `slot (not forced)` when the region is the same but for registers / stack offsets that the oracle did not derive, often the knock-on of a structural change elsewhere (fix that first). Calls and jump targets are compared masked (an object's calls are unrelocated; an inserted instruction moves every later label). A rung with no directive of its class is shown as `-`. The x64 oracle derives no
`order` / `hold` lines yet, so a `schedule` region is named, not forced. Forced compiles are an oracle, never a match.

## x64: cl 17.00 NColor (milestone 3)

`c2force.py --c2 17.00` forces the register **NColor** (ncolor.md; ncolsim is the model) gives a candidate's region.
Same directive file and report as on x86; the differences are the decision point, the names, the legality tests and
the callee-saved bookkeeping, all below.

```sh
# force s into rbx (callee-saved, so the prologue and the unwind data change) and check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/force64.cpp --func sum64 --force reg:s=rbx \
    --run tests/data/c2force/driver64.cpp -- /EHsc
# the oracle on a near-miss: directives derived from the original's bytes, written to a file to check in
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --image GAME.exe --va 0x<va> --size N \
    --write-directives FUN_<va>.c2force -- /Gy /W0 /GS-
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --directives FUN_<va>.c2force --image GAME.exe ...
uv run tools/c2force.py --hookchk 17.00
```

Inline lines (`inline FUNC PATH yes|no`, `--force inline:...`, `--force inlinelog:`) as on x86: "Inline decisions"
above (its x64 paragraphs); derived first, before the registers, when an original is given and nothing is forced.
Options as on x86, plus `--image EXE --va VA [--size N]` (the original's bytes: x64check's compare, relocations
resolved, and x64metrics' edits / shape / mapcost), `--asm-vs FILE` (an original listing, rows `+0x0000  mnem ops`),
`--max-compiles N` (the derive search, 30), `--write-directives FILE`. `--run` links with stock cl 17.00 x64 and an
x64 `kernel32.lib` made once from wine's x86_64 kernel32.dll exports (`work/c2force64/lib`; the staged SDK has none)
and runs under wine.

### The decision point and why it is the one **[C]**

Every NColor region gets its register from one call: NColProcessCandidateRegion's `call NColDeterminePhysregAvail`
(0x1006874c; the only call site; the recalc path joins it at 0x1006872d). DPA returns the physreg SYM (preferences,
then the order walk with its fallbacks A / B / C, then NColBestCoverage) and writes fullCover. Everything that makes
the choice *count* comes after it in PCR and later passes: the recalc / fold cost checks, the region's window
(R+0x2c / +0x30), its loads, `R+0x1c = P` (0x1006887b), NColUpdateRegisterUsage cutting P and every alias out of
the availability lists (so later candidates see the register taken; the callee-saved benefit goes to f6d0 for
Postspill), NColRewriteCandidate marking P used (P+9 |= 0x10), and after NColor the prologue, the saves and the unwind
codes. So the hook is **right after DPA returns, before PCR reads the result**: 17.00 `1006875b`, displacing
`mov [esp+0x18], ecx; mov [esi+0x34], 0x7fffffff` (11 bytes; 0x10068751 is c2ncol's FIRST probe, which displaces
0x10068751..0x10068756). There: ecx = P (0 = none), eax = fullCover, edi = L, esi = R, ebx = the region's useable
BV, [esp+0x38] / [esp+0x3c] = the region's first / last tuple, [esp+0x4c] = fullCover. A forced directive sets ecx to
the forced physreg SYM and eax and [esp+0x4c] to 1: PCR then takes the full-cover path exactly as if DPA had found
that register first. (The final store 0x10068877 would be too late: the loads and the fold decision were made for
c2's pick, and a partial pick has already been cut by NColSeparateProcessedRegion.)

Table: `force.reg` of `tools/c2builds/17.00.61030-x64.json` (kind `ncol`: at, the locations above, DPA, PCR's
range, NColFindFirstOverlappingAvailRegion 100c9120, NColDetermineCovered 1018f620, RegAttrib 10001a40, the TLS
offsets of the physreg table 0x113f4 and of the qword int initial set 0x11970). The cfg line is `fpoint64`.
`--hookchk 17.00`: a `call DPA` just before `at`, >= 5 bytes of whole instructions, no rel8 / rel32 branch into the
displaced bytes (inside PCR only instruction starts of the linear decode count: the byte scan alone flags the
`74 24` of `push [esp+0x38]`), and both called functions begin `push ebp; mov ebp, esp`. ok.

### Directives

`reg FUNC VAR[#k] REG`. FUNC is c2's name (`sum64` for extern "C", `?f@@YAHH@Z`). VAR is the c2ncol row name:
`i$1` (a variable's lifetime), `t327` (a temporary), `s9` (a symbol without a name); `i` matches every `i$N`.
`#k`: the candidate's k-th region in processing order (the k-th DPA call for it; a region folded afterwards still
counts). REG is rax..r15 or xmm0..xmm15 and stands for its whole family: the DLL takes the register of the pick's
width or view (rbx for a dword candidate is ebx, xmm3 for a double is fxmm3l). The first matching directive applies
to a region. Logged as on x86 plus the region: `# c2force <n> applied|same|refused <func> <var> web <lifetime>
gr <L> #<k> <had> -> <reg> avail <useable> tup <first> <last>[: why]`.

### Legality: what is refused **[C]**

In this order; a refusal keeps DPA's result.

| reason | check | why it is the right test |
|---|---|---|
| `noreg` | DPA returned 0 | no register covers any appearance (the region is folded / replaced by memory next); nothing to replace |
| `class` | REG's class differs from the pick's family (int 1..64, xmm-family 112..351) | the pick is in the candidate's class |
| `reserved` | rsp, RegAttrib bit 1, or REG not in the function's qword int set (TLS+0x11970) | NColMdPerFuncInit takes rbp out of the initial sets when it is the frame pointer (_alloca, a large frame) |
| `trimmed` | REG not in the region's useable BV (ebx at the hook) | NColDeterminePhysregUseable's set: the initial set minus NColMdTrimUseableRegisters (r13 in funclets / with a dynamically aligned frame) |
| `interferes` | `NColFindFirstOverlappingAvailRegion(P, first, last)` and `NColDetermineCovered(R.ranges, r, L, P)`, called from the hook | c2's own full-cover test (the one DPA's preference pass makes): every range of the region inside one available range of P, with the boundary tests at a range's ends (a tuple naming P as source / destination there). Unavailable = a call's clobber, a fixed register (argument, return, shift count, division), a REGSET, or a candidate allocated before |

`layout` guards the build offsets, as M1's check does: before anything else c2's pick must be the physreg table entry of its own number and a member of the useable set as read, and the forced physreg's number must read back; else nothing is forced. For `interferes` c2force names the
earlier candidate whose region holds the register over the range, else "a call's clobber, an argument / return
register or a fixed operand" (volatile registers) or "a fixed use".

Not refused because they are only preferences: anti-preferences (r12 / rbp / r13 as a base need a SIB byte or a
disp8), the preference windows of other lifetimes (fallback B), a scratch register freed too recently (fallback C),
callee-saved before scratch (the order). A register that covers only part of the region is refused (`interferes`)
where c2 found a full cover; where c2's own pick is a partial cover (NColBestCoverage), another partial cover is
forced ("x64 partial covers" below).

**Byte registers.** All 16 GPRs have a byte form with REX (spl bpl sil dil r8b..r15b are 53..64 in the byte family);
NColor never allocates ah..dh (no order list or initial set has 65..68), so the only conflict would be a fixed ah
(lahf / sahf, an 8-bit div) in the same instruction as a forced REX byte register. c2force scans c2's own listing
for an instruction naming ah/bh/ch/dh together with spl..dil / r8..r15 (`HIGH-BYTE CONFLICT`); none seen.

**Callee-saved registers, prologue and unwind [C, measured].** c2 decides the saves after register allocation from
the registers the rewritten code uses (NColRewriteCandidate's P+9 |= 0x10), and the emitter writes the prologue and
the UNWIND_INFO from them; it also shrink-wraps saves into chained .pdata fragments (tests/data/ncol/sum.c forced:
5 fragments). So a forced callee-saved register is saved, restored and described with no help, and c2force checks
it on every forced compile instead of trusting it: every callee-saved register the forced code names (any width)
must be saved by a UWOP_PUSH_NONVOL / SAVE_NONVOL(_FAR) / SAVE_XMM128(_FAR) of one of the function's fragments (or be
its frame register), else `NOT SAVED` (the forced object is then wrong and must not be used). Measured: sum64 saves
nothing, forced s=rbx saves rbx (`mov [rsp+8], rbx` + its unwind code); keep64 rbx,rdi -> r12,rbx; frame64
rbp,rbx,rdi,rsi -> r13,rbp,rbx,rdi; every real case below: nothing missing. One callee-saved effect is c2's own and
is reported, not refused: **NColPostspill** gives a callee-saved register back when the regions that use it earned
less than 3 (only recalculable regions have a finite benefit); the directive then reads `applied ... UNDONE later:
final <regs> (given back by NColPostspill)`.

### Validation (x64)

**Probes** (`tests/data/c2force/force64.cpp`, `driver64.cpp`; `tests/probes/c2force64.py`, 9 checks, run by
`run_tests` under C2_BUILD=17.00 through `c2force_x64_tests`):

- `sum64` (a leaf: every value in a scratch register): `s=rbx` **applied** (r9d -> ebx); `realize --c2 17.00
  --from-ncol --want-regs s=rbx` says **NOT FOUND** (no single or paired appearance / order edit of ncolsim gives it),
  so this forced state is out of reach of source edits. `t=rcx` applied, `n=rsp` **reserved**, `k=xmm0` **class**,
  `zz` **not reached** (no such candidate). The others move as later candidates do when a register is taken
  (a$1 rcx -> r9, t240 r11 -> r10). Unforced saves nothing; forced saves rbx (prologue and unwind).
- The derive path, without game data: the forced object's listing as "the original" (`--asm-vs`); the search
  from the unforced source finds `s$1=rbx t$1=rcx` again (its first, all-at-once trial also names a$1 and t240,
  which then get those registers anyway: `same`) and reaches edits 0.
- `across64`: `x=r10` **interferes**, no candidate holds it (the calls' clobber); `y=rbx` **interferes**, `r$1 holds
  ebx over a..e` (processed first).
- `frame64` (_alloca): `p=rbp` **reserved** (the frame pointer; useable lists no rbp).
- `keep64`: v lives across a call that may throw: rbx -> r12 **applied**, the prologue and unwind data save r12
  instead of rdi.
- **Run-time equality**: unforced and forced objects linked with driver64.cpp and run under wine print the same 35
  lines (sum64 over 14 lengths with the global it writes, across64, frame64, keep64 with a callback that throws on
  odd values, caught by keep64's caller: the exception unwinds through the forced keep64 and its forced saves).
- Determinism: two uncached forced compiles of the same directive file give the same code bytes (only .debug$S's
  timestamp differs); the compile cache keys on the directive file's text.

**`trimmed` has no probe**: an `__declspec(align(32))` local makes an rbp frame but not FUNC+0x84 != +0x80, so r13
stays useable (align64 in force64.cpp: `a=r13` applied).

**Real cases.** The x64 lifter's bench rows (lbench64) whose code is already right and whose registers or slots
are not (x64metrics shape 0, mapcost > 0): **224** rows of a retail x64 game built with cl 17.00 (the rows, their
addresses and the per-row results stay in work/, not here). Each row's function is lifted again (lift2il64's first
four variants), compiled with the traced 17.00 under the row's flags, the closest variant kept, and the directives
derived from the original's bytes by the search (`--image`), at most 30 forced compiles per function; the score is
x64check's byte compare with relocations resolved.

| outcome | rows |
|---|---|
| a register pair differs (regpairs not the identity) | 123 |
| ... **forced to 0 differences: bytes equal** | **59** (1..6 directives, most 2..3; 55 of them change the callee-saved saves) |
| ... closer, not equal (median 22 -> 6 edits; 53 with fewer differing bytes, 10 with a shape difference left) | 60 |
| ... no move brings it closer | 4 |
| only stack slots differ (the register map is the identity): "x64 slots" below (21 forced to bytes equal) | 101 |

So for 59 of the 123 register-differing functions NColor's register choice is the **only** difference: the
inverse search (realize --from-ncol, ncolsim want) has a precise target. The residuals keep a second cause: most
often the slots (the remaining mapcost with an identity register map), sometimes a refusal that shows the original's
lifetimes differ from ours (one: the original keeps a value in rdx over the range where our a0 still holds it,
`interferes`, so no choice in our lifetime structure gives it). Unwind check: no forced object of the 224 names a
callee-saved register its unwind data does not save. Files: in work/ (batch.py, results.json; not published).

### x64 partial covers: `reg FUNC VAR#k REG` on a region NColBestCoverage split (2026-12-03)

```sh
uv run tools/c2force.py --c2 17.00 tests/data/c2force/partial64.cpp --func pc2 --force 'reg:p#1=rdx' \
    --run tests/data/c2force/partialdrv64.cpp
```

**What there is to choose [C, ncolor.md 4.3, 4.4].** DPA returns a full cover whenever a register of the order list
covers the whole region (the walk and its fallbacks A / B / C). Only when none does it calls
`NColBestCoverage(L, R, useable, first, last, &nRanges)`: every useable register of the order is scored by the
clusters of the region it can hold (benefit of the appearances less the entry costs, weighted 4^depth), the best
score wins, its clusters go to the range array (TLS f668) and their count to `nRanges`, and PCR's partial path
(NColIsLousyCoverage / NColTryToImproveAllocation, then NColSeparateProcessedRegion) cuts the region to those ranges
and processes the rest again. Which register wins is a score: a heuristic among registers that each cover a part.

**How.** At the same hook as `reg` (after DPA, 1006875b), when the full-cover test refuses REG (`interferes`) and
c2's own pick is a partial cover (fullCover 0 at the hook), the DLL calls NColBestCoverage again with a useable set
holding REG alone (a one-node sparse BV in the DLL): BestCoverage fills f668 and the count for REG exactly as it does
for its own winner, and returns REG when REG covers some part. The DLL then sets the pick to REG and the count where
PCR keeps it (DPA passes its `&benefit`, PCR's `[esp+0x20]`, to BestCoverage as `&nRanges`; table keys `force.reg.best`
1006a030 and `nranges` s8), fullCover stays 0, and PCR's partial path runs as if REG had scored best; every step
after it is c2's (NColTryToImproveAllocation may still replace it, as for c2's own winner). `--hookchk 17.00` checks
that `best` begins as a function, that DPA pushes `[ebp+0x1c]` as BestCoverage's last argument and that PCR passes
`[esp+0x20]` as DPA's `&benefit`.

**Legality.** Allowed only where c2 itself takes a partial cover: then no register covers the whole region, and
c2's choice was among partial covers by score; REG must cover a part (BestCoverage restricted to REG returns it).
Refused `interferes` otherwise: when c2 found a full cover ("c2 found a full cover, so it never takes a partial
one") and when REG scores nothing. The other refusals (`class`, `reserved`, `trimmed`) are unchanged. The report:
`applied ... rax -> rdx; a partial cover, as NColBestCoverage takes one (N ranges; ...)`.

**Probe** (tests/data/c2force/partial64.cpp, partialdrv64.cpp; `c2force64_partial_tests` in tests/probes/c2force64.py):
nine values live across every call take the callee-saved registers, so p has no full cover; BestCoverage gives its
region #1 rax over 24..31. `reg p#1 rdx` applied as a partial cover (7 edits, 79 instructions both); `reg c rcx` (c's
region has a full cover, r14d) refused `interferes`; run equal (85 lines). The forced rdx sits in an argument
register at the next call, which the register-argument review flags (REVIEW), as it should.

**Not forced still:** the window stealing of NColTryToImproveAllocation, NColMakePhysregAvail's forced spills, and a
partial cover that is not BestCoverage's clusters for REG (another cut of the region).

### Limits (x64)

- One choice per region: the register of a region DPA returned, a full cover, or a partial cover where c2's own pick
  is one ("x64 partial covers" above). The window stealing of NColTryToImproveAllocation, NColMakePhysregAvail's
  forced spills and the regions that get no register are not forced; nor are values NColor never sees (fixed / pre-assigned registers of the IL, the
  emitter's scratch registers).
- The derive search is greedy (one move at a time on top of the kept ones, all moves together first). Two moves that
  only help together and that refuse alone are tried by the pair trials (`--pairs N`, section "Pair trials" under
  the derive): the moves its steps proposed and did not keep, in pairs on top of the kept ones, and a move refused
  `interferes` with the move of the candidate holding its register to the register the refused one kept; a kept
  pair starts the greedy steps again. What the pair trials cannot reach is a move the register map never proposes:
  x64metrics' regpairs is one map for the whole function (`our register -> the original's` by vote), so a value
  that the original keeps elsewhere while the majority of its register's uses agree is never a candidate (a test
  function with b$1, y$1 and z$1 in ebx, the original with y$1 in edi: ebx -> ebx wins the vote, no move names y$1).
- Stack slots: the next section (M2 on x64).

## x64 slots: cl 17.00 StackPack (milestone 2 on x64)

`slot FUNC VAR OFF` under `--c2 17.00`, with the x86 contract: VAR moves into bytes the frame already has (one
colour's slot), the frame size never changes, every move is checked as a whole layout by c2's own rules and refused
with the reason otherwise, and the later readers see the move.

```sh
# swap two locals' slots, and a local colour's q with home p1's f (the two spaces), then check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/slots64.cpp --func many64 --force 'slot:e$=4' \
    --force 'slot:a$=0' --force 'slot:q$=p1' --force 'slot:f$=8' --run tests/data/c2force/slotdrv64.cpp -- /GS-
# derived from the original: registers first, then slots on the register-forced compile
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --image GAME.exe --va 0x<va> --size N \
    --write-directives FUN_<va>.c2force -- /Gy /W0 /GS-
```

**Two spaces, so OFF says which [C].** The packer gives a parameter colour's members the parameter's home, offset
8 + 8i from the entry rsp's return-address slot, and a local colour's members a packed offset ascending from 0
(slots.md 6; work/port1700/slots_map.md 2.4 f). The numbers overlap (packed 8 and home p0 are both 8), so OFF is
`pI` for home slot I (p0..p3 the register homes, p4.. stack arguments) and an integer for a packed local offset: the
`offset` column of `c2trace.py slots`; the listing's `name$ = N` is packed + A for a local (A the outgoing-argument
area) and 8 + 8i + F + pushes for a home. VAR is the listing's name (`x$`, `tv12`, `$T3`), its stem (`x`), or
`@IDX`; the x64 listing numbers a block's locals itself (`ch$1`), so the DLL names every auto by its stem `ch$` and
two of the same stem are `ambiguous` (give `@IDX`). Log lines as on x86, positions written `p1` / `16`:
`# c2force N applied FUNC v_lh1$ elem 0 size 8 p0 -> p1 slot p1 8`.

**The decision point and why [C].** ColorStackElements' own exit (100e1e5b) has 4 bytes before its `ret 8`, too few
to displace, so the hook is its caller: `StackPack::StackPacking` right after `call ColorStackElements` returns,
**10091af9** (`mov ecx, edi; mov [ebp-4], ecx`, 5 bytes; esi = this). There every element has its packed offset, the
overlay list (TLS+0x11500, one node per colour, newest first) is built, and the colour sets and LiveOnDef are not yet
freed (the loop at 10091afe frees them). Nothing has read an offset yet: StkStackAlloc then allotemps the cookie, EH
catch objects and over-aligned locals above Alloc_local (bytes no overlay holds), MdmCalculateFrameInfo sizes the frame
from Alloc_local and asks MdmUsesOneParamHomeLocation which homes are free for callee-saved saves (a home is used when
its overlay lists another SYM), and MdmInsertEntryExit gives every SYM listed with a parameter (StkGetOverlayedSyms) the
home delta F + pushes and every other local + A (slots_map.md 1.3, 3.2, 3.4). So an applied move also takes VAR out of
its node's list and appends it to the target node's (at the tail: StkUpdateOverlayOffsets reads the head); a local
node none of whose members stays gets size 0. The colour of each element is read from the colours' member sets; the
node of colour c is the (ncolours - 1 - c)-th of the list, and the count must equal the colour count (else `layout`).
Table: `force.slot` of the 17.00 build table (kind `stackpack`: `at`, `this`, the TLS offsets of FUNC, the overlay
list, the no-home switch and MOD, the FUNC / StackPack / SYM offsets; cfg line `fslot64`). `--hookchk 17.00` checks
that `at` follows `call ColorStackElements` (100e1b40), >= 5 bytes of whole instructions with no branch or return in
them, and no rel8 / rel32 branch anywhere into them.

**Legality, in this order [C]** (the rules ColorStackElements (c) 0x100e1e89..0x100e1f13 and colorElemental
0x10052ec0 apply when they place an element):

| reason | check |
|---|---|
| `missing` / `ambiguous` / `duplicate` | as on x86 (the refusal lists every element with its position) |
| `param` | VAR is a parameter (kind 5; the dummy parameters `tvN` that fill unused homes too) |
| `gs` | a colour has a GS level (/GS buffers; not checked, so refused) |
| `layout` | the overlay node count is not the colour count, or VAR is not listed in its colour's node, or its offset is outside that node's range: nothing is forced |
| `param-home` | OFF is a home and c2 offers no homes to locals here: FUNC+0x9c clear (dynamic alignment, ...) or TLS+0x116b8 set, a /GS cookie (MOD+0x396 & 1 and FUNC+0x68), GS copies (FUNC+0xe4 & 1) |
| `noslot` | no such home (`pI` past the parameter colours), VAR larger than the home's colour (align4 of the parameter's size), or no local colour's range holds [OFF, OFF + size): the frame would grow |
| `align` | a home: (8i) % (1 << (SYM+0x30 - 1)), the packer's own home test; a local: OFF % min(that, FUNC+0x4c or 16) |
| `shared` | another auto with the same storage record overlaps |
| `overlap` | an element of the same space whose final range (moved ones at their target) meets VAR's, with X in LiveOnDef[VAR] or VAR in LiveOnDef[X] or either never shares (SYM+0xa & 4: a parameter only passed on as a call argument refuses every local) |

The directives of one function are a target layout, checked as a whole as on x86 (swaps apply; a move across the two
spaces is one, `many64`'s q$ <-> f$).

**The frame check (x64 only).** Moving a local into or out of a home changes which homes are free, and c2 decides
the callee-saved saves after packing: it saves a register in a free home instead of pushing it when that is not
dearer (MdmCalculateFrameInfo's smallest-k rule, slots_map.md 3.4), and puts a shrink-wrapped save in the lowest
free home (slots.md 6.3 rule 5). So every forced compile with slot directives is compared with the same compile
without them (the register directives only): its UNWIND_INFO per .pdata fragment (allocation, pushes, frame
register, the set of saved registers, each save's offset) and `sub rsp`. If the allocation, the pushes, the frame
register or the saved set differ, the moves that touch a home are refused `frame` (all of them when none does) and the
function is compiled again without them: the frame size stays. If only a save's offset differs ("re-homed": rbx in p2
instead of p3), the move stands and the report says so: that is c2's own follow-up, and it is the original's layout
when the original's locals left the same homes free. Probe `frame64b`: t (indexed, so exact liveness) is dead before
x, y, z, which take the three homes a call-argument-only parameter does not refuse; c2 pushes rbx, rsi, rdi. x moved
into t's bytes frees a second home, and c2 would then save rbx and rsi there (`alloc 48 push rdi,rsi,rbx saves - ->
alloc 48 push rdi saves rbx,rsi`): refused `frame`. The existing callee-saved check (every callee-saved register
the code names is saved) runs on every forced object as before.

**Derive.** With `--image` / `--asm-vs` and no directives: the register search first (M3); when the result is not the
original's, c2slots traces the register-forced compile and `orig_map` reads the original's frame (orig_slots64:
homes 8 + 8i, locals packed = key + body depth - A; its info now carries each element's region, so a home and a packed
8 are told apart); every element the original has elsewhere with a majority of the votes becomes a candidate (`pI`
for a home, the packed offset for a local; a split vote, an original home that is none of ours, or a negative packed
offset is printed and not derived). A candidate is named as the DLL matches it (dllname64: the stem `x$` for the
listing's block local `x$1`, `@IDX` for a shared stem; before 2026-11-29 the listing's `x$1` was passed and refused
`missing`, so a block local's move was never kept: a probe with one, `x$1` from p2 to p3, edits 5 -> 0;
slots64.cpp has no block local). The candidates are tried as the register search tries its moves: all at once,
then each alone on top of the ones kept, the closest kept while it gets closer; a trial whose frame differs in size
(above) does not count. The budget is what `--max-compiles` leaves after the registers. `--write-directives` writes
the reg and slot lines; the dropped ones stay as comments.

**Validation.** Probes `tests/data/c2force/slots64.cpp` + `slotdrv64.cpp` (`tests/probes/c2force64.py`, 12 slot
checks with M3's 9):

- `apart64`: b$ into the empty dummy home p3 **applied** (rbx's home save follows: re-homed); x$ into a$'s home
  `overlap` (every escaped local is in every later call's may-use set, so all three conflict); zz `missing`.
- `many64` (four homes and three local colours, all live): e$ / a$ swap local slots and q$ (8 bytes, a local colour)
  / f$ (home p1) swap spaces, all four applied as one layout; e$ alone into a$'s slot `overlap`; at 2 `align`; b$ at
  16 `noslot` (no local colour there); c$ into d$'s home `overlap`.
- `keepn64`: n is only a call argument: x$ into its home `overlap` (never shares); n$ itself `param`.
- `dyn64` (a 32-byte aligned local: dynamic alignment): x$ into a home `param-home`. `gsbuf64 /GS`: `gs`.
- `frame64b`: `frame` (above). `saves64`: x$, y$ into the dummy homes applied, rbx's home save follows into p0.
- Derive: many64's forced object as "the original" (`--asm-vs`): the four moves derived from the unforced source,
  edits 0; the written file through `--directives` gives the same.
- **Run-time equality**: the applied cases (apart64, many64, saves64), forced and unforced, linked with slotdrv64.cpp
  (use64 also reports two live locals at one address) and run under wine, print the same.

**Real cases.** The 161 x64 lifter rows M3 left (above): the 101 "only stack slots differ" rows (shape 0, the
register map the identity, mapcost > 0) and the 60 "closer, not equal" ones, each derived from the original's bytes
(`--image`, registers then slots, at most 40 forced compiles) and scored by x64check's byte compare (batch and per-row
results in work/, not here).

| rows | **bytes equal** with the forced choices | the rest |
|---|---|---|
| 101 "slots only" | **21** (slot directives only, 1 to 4 lines: mostly a local into another home, the original's homes free in another order, slots.md 6.3) | 5 closer with slots applied; 75 nothing to derive: 35 have no packed element (parameters only), 40 have every element at the original's offset already |
| 60 "closer, not equal" | **22** (the M3 registers and 1 to 4 slot lines) | 38 left, 30 of them closer than with the registers alone |

So 43 more functions reach 0 byte differences (M3: 59). What blocks the other 118, from the aligned listings: 82
differ only in **a register that the majority map hides** (one value in rcx where the original has rdx while rcx and
rdx map to themselves everywhere else, so x64metrics' regpairs are the identity and the register derive names no
move): the "slots only" label was the metric's, not the cause; 16 differ in **where a callee-saved register is
saved** (a home the original left free that ours uses for a parameter or the other way round: no element moves,
slots.md 6.3; 15 of them with a hidden register too); 9 keep an element slot difference next to saves or registers;
10 have a shape difference; 2 have equal listings and 1 or 2 differing bytes (an encoding, not a choice). Refusals on
the way: 2 `overlap` (an original home where our compile keeps another live local), dropped by the trial search; no
`frame` refusal and no `NOT SAVED` in any forced object.

### Limits (x64 slots)

- Only moves into bytes the frame has (no new colour, no frame growth); not in /GS-buffer functions; parameters stay.
- The frame check refuses whole groups: every home-touching move of the function when the frame size changes (it
  does not search for the one move to drop).
- Functions whose only frame elements are parameters (StackPacking returns before ColorStackElements; most leaf and
  register-only x64 functions) have nothing to move. Their `[rsp+N]` differences are the callee-saved saves, whose
  homes c2 picks from MdmUsesOneParamHomeLocation's answer (a parameter's home referenced or not, slots.md 6.3):
  not forced (a `home` directive at MdmCalculateFrameInfo would be the next step).
- Spill slots: NColor spills to a temporary (an ordinary element, movable) or into the parameter's own home
  (NColAttemptToReuseParamHome: the parameter's element, refused `param`).
- The funclets' own frames (EhFuncletStackAlloc), the fresh-stack path (/RTC) and FrameChain builds are not read.

## x64 colours: `corder` / `cwidth` on cl 17.00 StackPack

The x86 directives, same syntax and log lines (`(rsp frame)`), under `--c2 17.00`. On x64 a slot move cannot give a
different layout of whole local colours either: a 16-byte array colour cannot move into a 4-byte colour's slot, and a
1-byte colour sits unaligned wherever allotemp puts it (align_base: no rounding for size 1).

```sh
# the 32-byte colour below the 16-byte one, a char's colour aligned to 4; check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/colours64.cpp --func mixed64 --force 'corder:y$<x$' \
    --run tests/data/c2force/colourdrv64.cpp -- /GS-
uv run tools/c2force.py --c2 17.00 tests/data/c2force/colours64.cpp --func onechar64 --force 'cwidth:c1$=4' -- /GS-
```

**The decision point [C].** ColorStackElements 0x100e1b40: (e) the order (QSortColors when T > 0x80, a cookie or
GS copies; PartitionSortedColors in FrameChain builds, whose cold path returns to 0x100e1d93), then (f) the offset
loop at 0x100e1d93: `xor esi, esi; mov [ebx+0x11500], esi` (the overlay list reset; ebx the TLS block),
`cmp [edi+0x28], esi; jle exit`, then **0x100e1da4** `mov eax, esi; mov [ebp-0x18], esi` (5 bytes, reached once,
only with at least one colour; the loop's back edge is 0x100e1da9). That is the hook: the sort is final, no colour has
a base, and the loop then reads each 0x1c-byte record (+8 size, +0x10 the home offset, +0x14 alignment) in index
order, pushes the overlay nodes in that order and gives the members their base, so a permutation of whole records
and a wider +0x14 are what every later reader sees (StkStackAlloc, MdmCalculateFrameInfo, MdmInsertEntryExit, the
overlay queries, force_slot64's node order). 0x100e1d93 itself is taken by c2slots' "sorted" probe, whose displaced
bytes run to 0x100e1d9a, so the point sits after it. The loop runs c = 0 .. n-1 ascending: a parameter colour gets
its home (8 + 8i), a local colour `allotemp(size, align)` upward from 0, so address order is index order and colour
nparams is the lowest local slot. Table: `force.slot.colour` 100e1da4 and `cthis` edi (StackPack) in the 17.00 build
table; cfg line `fcolour64`; the StackPack / SYM offsets are fslot64's, so the point is set up with the slot point.
`--hookchk 17.00` checks it follows the overlay reset `mov [ebx+0x11500], esi`, >= 5 bytes of whole instructions
with no branch in them, and no rel8 / rel32 branch into them.

**Legality [C].** The x86 table (missing, ambiguous, nocolour, same, gs, bad, narrower, align), with x64's spaces:

| reason | x64 check |
|---|---|
| `param` | an element of a parameter colour (index < nparams: a parameter, a dummy parameter, or a local that joined a home): homes and local colours are separate spaces, and a home is never reordered or widened |
| `align` | cwidth N above the cap FUNC+0x4c (16, or the dynamic alignment's requirement), which allotemp would cut it to |
| `gs` | any colour with a GS level (/GS buffers next to the cookie, which StkAllocateSecurityCookie allotemps above them) |
| `frame` | the forced compile's frame (per .pdata fragment: allocation, pushes, frame register, the set of saved registers; `sub rsp`) is not the register-only compile's: every colour line of the function refused, compiled again without them (slot lines then get their own frame check) |

A new order or width changes allotemp's padding and so the top of the locals; when that moves F (or the saves that
fit), the frame check refuses it. Probe `onechar64`: `cwidth c1$ 16` grows the allocation 56 -> 88, refused `frame`.

**Derive (after reg and slot).** With `--image` / `--asm-vs` and no directives, when the registers and slots leave a
difference: c2slots' map of the original on the register-forced compile, the local colours only (an element the
original has in a home, region 1, takes no part), derive_colours as on x86 (cwidth N up to 16 where our base is the
original's plus 1..N-1; corder of the colours whose address order differs). The candidates are tried as the slot
moves are (all at once, then one at a time on the kept ones), once with the slot lines found before and once without
them (a colour move changes what a packed offset names); a trial whose frame is not the register-only compile's does
not count; then the slots are derived again on the best colour-forced compile. Names: the DLL's stem (`x$` for the
listing's `x$1`), `@IDX` when two elements share a stem. `--write-directives` writes the colour lines after the slot
lines (their order in the DLL's numbering).

**Validation.** `tests/data/c2force/colours64.cpp` + `colourdrv64.cpp`, 10 checks in tests/probes/c2force64.py:
`three64` (three 16-byte arrays) `x$ < z$ < y$` applied, `n < x$` param, `zz` missing; `mixed64` `y$ < x$` applied
(a 32-byte colour below a 16-byte one: x$ 48 -> 80, y$ 64 -> 48); `twoin64` x and y one colour: same; `onechar64`
(four escaping parameters, so no home is offered) `cwidth c1$ 4` applied (33 -> 36, i$ 36 -> 40), i$ 2 narrower, 3
bad, 32 align, 16 frame; `inhome64` h$ in n's home: both param; `gsbufc64 /GS` gs; derive: the forced mixed64 and
onechar64 as "the original" give `corder y$ < x$` / `cwidth c1$ 4` and edits 0, and the written file through
`--directives` the same; run-time equality under wine for three64, mixed64 and onechar64.

**Real cases.** The 118 x64 lifter rows that registers and slots left unmatched ("x64 slots: real cases" above),
derived again with colours after the registers and the slots (`--image`, at most 60 forced compiles; batch and per-row
results in work/, not here): **no colour line derived in any row, so none reaches 0 byte differences through
colours** (before and after: 0 of 118; no row's forced result changed). The packing itself is why: 56 rows have no
packed local (parameters only), 61 have at most one local colour (a single frame element at packed offset 0, where
the original has it too), and the one row with three local colours differs in two elements the original keeps in
parameter homes, which is a home / slot difference, not a colour order. Those functions have their locals in the
homes; what keeps the 118 apart is what the slot work found (a register the majority map hides, where a
callee-saved register is saved, shape), not the colour order or width.

### Limits (x64 colours)

- Only local colours, only orders and widths of the colours c2 made (no colour split or joined, no element moved
  between colours: that is `slot`); homes, /GS buffers, the cookie, EH objects and over-aligned locals (allotemped
  after the packer) stay where c2 puts them.
- A frame change refuses every colour line of the function together.

## cl 17.00 (Visual C++ 2012): both compilers, every kind (2026-12-17)

`--c2 17.00` is the compiler that makes x64 code, `--c2 17.00-x86` the one that makes x86 code (both 17.00.61030, the
same source built twice). `tools/c2force17.py` drives them: c2force.py hands it every `17.00-x86` run, and a `17.00`
run with a kind the older x64 driver (reg, slot, corder, cwidth, inline, and its derives) does not have. It applies
given lines in one forced compile and derives nothing itself; `tools/derive_prio.py` (pop order, "The prio derive"
below) and `tools/derive17.py` (registers, x86) derive lines from an original. derive17 prints under each `reg` line
it derives a `# why VAR:` comment: what NColor's model says kept VAR out of that register in the unforced compile (the
candidate holding it, a preference window, ebx / ebp as the x86 walk's last resort) and the levers (ncolor.md 15).

The three tools are one Rust crate, `tools/c2rs/crates/force17` (`c2scope force17`, `prove-layout`, `derive17`); the
Python files start it. What a project's own Python modules decide (how a file is built, which compiled function stands for
an address, what is byte-exact, how a marker reads) is asked of them in a process of their own, `prove_layout.py --host
REPO`. The register search (`derive/search.rs`) is also the one c2force.py's x64 derive and `derive_prio.py --then-reg`
run. Saved answers of the Python these tools replace: tests/c2force17_saved.py, prove_layout_saved.py and
derive17_saved.py (the last two need MSVC-2012-Decomp beside this checkout or at `MSVC2012`, and say so when it is not
there).

```
tools/c2force.py --c2 17.00-x86 SRC.cpp --func F --force blocks: -- /O2            # list F's blocks
tools/c2force.py --c2 17.00 SRC.cpp --func F --force 'layout:0,2,4,3/1,5' --run DRIVER.cpp -- /O2
tools/c2force.py --c2 17.00-x86 SRC.cpp --func F --directives F.txt --asm-vs ORIG.txt --write-directives OUT.txt -- /O2
```

**Setup.** Visual C++ 2012 alone will do: neither the 2005 compiler (the repository's `setup.py --vs2005` is for the
2005 tools) nor a Windows SDK. The tracing DLL is compiled by the x86 cl 17.00; without an SDK it declares the
Windows functions it uses itself and makes its own kernel32 import library (`c2trace.kernel32_lib`).

```
uv sync
uv run tools/c2stage_vs2012.py --x86 ROOT   && uv run tools/c2build.py setup --c2 17.00-x86    # makes x86 code
uv run tools/c2stage_vs2012.py ROOT         && uv run tools/c2build.py setup --c2 17.00        # makes x64 code
```

ROOT for `--x86`: MSVC-2012-Decomp's `work/vc11` (its `tools/setup.py` downloads it from Microsoft) or an unpacked
Visual C++ 2012 Update 4 or 5. For x64: an unpacked Visual C++ 2012, set up after `--x86`, whose cl builds the DLL
(else the 2005 one, if it is set up). `--run` links programs, which needs the Windows 8 SDK's libraries.

`--run -` links the source alone (it has its own main). Exit status 0: every line applied and the outputs are equal.

### What a profile decides

The free 2012 tools have no profile-guided optimisation, and an original built with it cannot be matched by source. A
profile acts on c2 in a few places; each is set directly, in an ordinary compile:

| a profile's effect | line |
|---|---|
| block order, hot and cold sections | `layout FUNC ORDER` (`blocks FUNC` lists the blocks) |
| a function compiled for size or for speed | `speed FUNC on|off` (`ncolor=on|off`: the register allocator alone, x86; no profile does that) |
| calls inlined or not | `inline FUNC CALLEE[#k] yes|no` |
| the double-aligned frame (`and esp, -8`) in a function with no 8-byte floating locals, or the frame rounded up to a multiple of 8 (an unused 4-byte slot, `push ecx` / `pop ecx`) (x86) | `frame FUNC align on|off|pad` |
| callee-saved registers pushed in the prologue or later, past an early return (x86; not the profile: the frame's alignment, "Shrink-wrapping" below) | `shrinkwrap FUNC off|on`, `shrinkwrap FUNC REG entry` |
| registers, spills, pop order | the ordinary kinds |

**Layout.** ORDER names the blocks in their new order, separated by commas; `*` is every block not named, in its own
order; what follows a `/` goes to the cold section. With a `/`, a switch to the cold section that c2
made itself (blocks a profile never saw: `PogoOptSeparateDeadCode`) is taken out first, or the function would come out in
three parts; a refused line and an ORDER without `/` leave it. Block 0 stays first. ORDER is read whole (up to 8191
characters: the 255-character limit of a VAR does not apply), so functions with hundreds of blocks fit. The point is dop2_FinalFlowOpts after
FgDoLateFlowOpts, where c2's own PogoOptCodeMotion runs in a profiled build. Moving a block never changes what the code
does: one that fell through gets a jump to its old successor, or its conditional jump is inverted. FgCodeMotion's own
block moves are off in a laid-out function (they undid an order once, tests: `cm`). Checked against a real
profile-guided build of tests/data/c2f17/p.c by 17.00.50727 x86 tools: the same blocks, inverted
branches and cold pieces in both functions compared. Not compared with a profiled x64 build.

`blocks F` says how each block ends: `jcc -> T`, `jmp -> T`, `falls`, `ends` (a return). `jmp -> -1 end` is the jump
to the function's end that follows a call that does not return (c2 writes it as `int 3` at the end of a section and
drops it elsewhere); `jmp -> -1 out` is a tail call.

**What FgCodeMotion does after the layout** (x86, 2026-12-19). FgCodeMotion (0x50de2230 in the x86 compiler
17.00.61030) runs after the layout point, in a profiled build too (after PogoOptCodeMotion). Three parts of it move
blocks; the layout's events say what each did:

| part | in a laid-out function |
|---|---|
| pass 1: FgCanMoveCode, a block entered only by jumps moved to one of them | off, as before (`blockmove`'s pass-1 sites never reached) |
| pass 2's move (0x50de2906): a `jmp` whose target block is not entered by falling into it, because the instruction before the target's label is an unconditional jmp elsewhere, gets the block pulled up behind it and is deleted, whatever the block's size. Not when a label lies inside the range from the target's label to its jump or return (then c2 only copies it, and only up to the size limit: `codemotion`), and once a cold section exists, not across sections | on, as in a profiled build. Each pull is an event of the layout line, `block 3 pulled up behind block 6's jmp (FgCodeMotion)`, and a `blockmove` site (`flowlog`: `blockmove L8#1 pull`); `blockmove FUNC L8 off` keeps the block where it is (tests: `fi`) |
| the last part (0x50de22db): every block that ends in a call that does not return moved to the end of the function | off: it runs only when TLS+0x10700, the profile mode, is 0 (0x50de22e0), so a profile-use build never moves them. Event: `FgCodeMotion's move of blocks that end in a call that does not return to the end is off, as in a profiled build` (tests: `nr`) |

So a pull is part of what the original's build did, and the order that gives the original may name a block where the
pull then takes it from: in MSVC-2012-Decomp's 0x100fecb0 the order is `0,1,2,8,9,4,7,5,6,3`, and block 3 ends up
behind block 6's `jmp` (which goes). A return block may stand where the original has a copy of it: FgCodeMotion copies a
return of one or two bytes over a `jmp` to it (the copy test), and the label of a return block that a block falls into
keeps the block before it from being pulled. In 0x100bfeb0 the original's `mov eax, ecx; ret` is block 8 falling into
the return block 10, with block 10 placed right after 8 (`0,1,3,4,6,7,8,10,5~,2,9`); the `ret` at the end is the copy.

**Which successor gets the jcc: `B~`** (x86, 2026-12-19). A block that ends with a conditional jump and has neither
of its successors after it in the new order ends with two jumps. By default the layout keeps c2's own conditional
jump and adds a jump to the block it fell into: `jcc T; jmp B+1`. A `~` after the block's number swaps the two, with
the condition inverted: `jncc B+1; jmp T` (`layout F 0,1,3,4,2~,5,6`). It is refused, and the whole line with it, when
the block does not end with a conditional jump, when its jump is not to a block, or when either successor follows it
(then there is one jump, and the layout already chooses it). `blocks F` shows which blocks end `jcc`; the layout's
events say what was done (`block 2's jcc inverted to 3, its jmp to 1 (~)`).

c2's own choice, in a profiled build, is PogoOptBranchPairPeep (0x50f85760 in the x86 compiler 17.00.61030, image
base 0x50d60000; called from PogoOptCodeMotion, 0x50f85db0, after the blocks are placed), which runs only when the
profile is in use. It numbers the labels in their final order and looks for a conditional jump followed directly by
an unconditional one (no label between them, both plain jumps to labels). A target is *forward* when its
label comes after the block's own label. With the branch's counts from its PROBEINFO (taken at +0x20, not taken at
+0x28), it calls the swap (InvertCBranch and ReplaceBranchTarget on both, what FgInvertAndSwapBranches does) when:

| jcc target | jmp target | swapped when |
|---|---|---|
| forward | forward | not taken <= taken (the jcc ends on the colder successor; equal counts: swapped) |
| forward | backward | not taken > taken (the jcc takes the backward edge if it is the hotter one) |
| backward | forward | never |
| backward | backward | not taken > taken (the jcc ends on the hotter one) |

So the jcc gets a backward target when that is the frequent way and a forward one only when it is the rare way:
static prediction (backward taken, forward not taken). The same function also reorders two conditional jumps in a
row on the same flags so that the hotter one comes first, which `~` does not cover (`^` does, below). Without a profile the function
does not run, so the sense of a forced layout is the layout's default unless a `~` says otherwise.

**Which of two conditional jumps comes first: `B^`** (x86 and x64 17.00.61030, 2026-12-24). A `switch`'s compare tree
gives `cmp; jg A; je B`: two jumps on the same flags, the greater-than one first. In a profiled build
PogoOptBranchPairPeep puts the second one first when it is taken more often (`cmp; je B; jg A`), and only when the
two conditions can never hold together (its table TupCCExclude), so the code does the same. `B^` makes that swap for
block B, which ends with the first jump, and block B+1, which is the second jump alone: `layout F 0,1,2,84^,85,*`. The
whole line is refused when block B+1 has other code, a label, or a mark of its own, when it does not follow B in the
order, when its jump target follows it (its jump is then inverted), or when both jumps could be taken. The event is
`block 84's jcc to 98 and block 85's to 97 traded places (^)`. Two pairs of the function WvmLoIntrin of c2.dll itself
(0x100eefd0) are of this kind: with `4^` and `84^` the 192 instructions of its hot part come in the original's order.

**Proving a function of MSVC-2012-Decomp** (`tools/prove_layout.py [VA ..]`). That project's `layout` functions have the
original's instructions in another block order (`--record` writes a proven order into the marker, `forced 0,3,1,4,2`); the order is the profile's (c2.dll itself is a profile-guided build). The
tool reads the order off the original (each block's place, from the project's own pairing of the two versions), forces
it, and asks the project's own check for byte-exactness. 2026-12-17: 9 of 10 proven, one to a dozen blocks each, all 5 of
c2's own functions among them. Not proven: `_Tidy` (0x101018d0), which needs `/LTCG` (the tool compiles without it) and
has a cold piece (the check cannot compare those yet). Several orders can give the same bytes when c2 drops a block
(`xor eax, eax` where eax is already 0); the tool reports the one nearest to the unforced order.

2026-12-24: three things that ended in "our blocks do not line up with our code". Jump tables in our code are read as data
(they were decoded as instructions, so no count added up). A table with a hole, the 0 of a case that cannot happen
(`default: __assume(0)`), is read to its end. A block that is one `jmp` may come out as a copy of the small block it goes
to, also when that block jumps on. `--with lines:PATH` takes a directives file of the project, as a marker's `lines PATH`.
A function that is byte-exact with the `--with` lines alone is proven without an order. SetKind (0x10148220), 0x10100610,
RdrBinaryOps (0x101b0f70, with `--with frame:align=pad`), AreSameFinalLeaf (0x100b55e0, `--with frame:align=on`) and
SsaLoptRename (0x1005bb60, with its lines file) are proven, each byte-exact by the project's check; of 90 functions the
project had marked `forced`, drawn at random and searched again without their orders, 73 are found (71 before, none lost).

2026-12-19: the jcc sense and a sturdier pairing. For each of our blocks that ends with a conditional jump, the
project's pairing says whether the original's jcc there is ours or its inverse; an inverse where neither successor
follows the block in the order is written `B~` (section "Which successor gets the jcc"). And when c2's instruction
counts do not add up to our code (a tuple that is two instructions, `mov eax, 1` as `xor eax, eax; inc eax`; a jump to
the return block that comes out as a copy of it, `pop esi; ret`), our blocks are lined up by their jumps instead:
each block ends at its own kind of jump and every jump must reach the block c2 says. On the 57 functions the project
marked `layout` that day: 42 proven, from 0. Of the 24 whose only difference was one jcc's sense, 20 are proven (2 had
become other markers; one, 0x100bfeb0, gets the right sense but c2 then pulls the jmp's new target, a two-instruction
return block, up behind it). Of the 24 the tool could not line up, 19 are proven, 2 differ elsewhere, and 3 still do not line up:
two end in a call that does not return followed by c2's `int 3` (which the pairing passes over as padding), and in
0x100fecb0 c2 pulls a block up behind the jmp that reaches it even in our own order, as in 0x100bfeb0. Not proven, and not for the jcc sense: sizes that differ (9: an instruction one side has), cold pieces of
another size (2), and two functions whose jumps reach another copy of the same `pop esi; ret` return.

2026-12-19, later: 50 of the 57 proven (none of the 42 lost). The tool now lines our blocks up with the code as
FgCodeMotion leaves it after the layout (the pull events, section "What FgCodeMotion does after the layout"), pins
blocks that end in a call that does not return last (each then ends where the original's `int 3` or end follows), and
also tries a return block at each place where the original has a copy of it. New: 0x100bfeb0 (the return block
placed after the block that falls into it; the `ret` at the end is FgCodeMotion's copy), 0x100fecb0 (the pull is the
original's too), 0x100a3000 and 0x10184140 (no-return calls), 0x101b40a0 (a jump to a copy of the return), and
0x101087a0, 0x100e7200, 0x100e71d0. The seven left, none for the block order alone:

| function | what differs |
|---|---|
| 0x101f2bd0 | the original's `jmp` to a block that is only `jle`, replaced by a copy of that jcc, inverted (`jg`, falling into the jcc's other successor). FgCodeMotion copies no jcc and no flow kind makes this; not covered |
| 0x100e5f70 | the loop's back jump goes to the entry's own `test eax, eax` in the original; ours tests again at the bottom (the loop's shape, decided before the layout point) |
| 0x100f2b70, 0x10069170, 0x100e6460 | sizes differ: an instruction one side has (0x100e6460: a `mov edx, 0x9d8; jmp` stub in the hot part where the original enters its cold call directly) |
| 0x1019d1f0, 0x10120180 | a cold piece of another size |

None needs PogoOptBranchPairPeep's reorder of two jccs on the same flags.

2026-12-20: an instruction the order restores. c2 drops a second `xor eax, eax` in a block that falls through from the
`test eax, eax / je` that proved eax zero; in the original's order that block is not a fall-through, so the original
keeps it and our unforced build is a few bytes short (not a `layout` function by the project's check). When the
project's pairing of the two versions fails only on such instructions of the original (at most two, none a jump, call,
return or address), the search treats them as ours too: our blocks may each be one instruction short when they are
lined up, and a block of one instruction that has vanished from our code gets the place of the original's
instruction. The rest is the usual search, and the forced build must be byte-exact. Of 11 MSVC-2012-Decomp
functions with that first difference (0x10199320 WGFindLoop, `layout 0,3,1,2,4,5`, and 0x10087150, 0x1008fba0,
0x100b4520, 0x100ff890, 0x10104e80, 0x10158390, 0x101874a0, 0x101983c0, 0x101a12c0), 10 are proven, each by the first
order tried; 0x10049620 is not this case (the original has a second return block of its own).

**Speed.** `speed FUNC off` in an `/O2` compile gives the code of `/Os`, line for line, on both compilers (two functions);
`on` in an `/O1` compile is checked to apply and to keep the program's output.

**Speed for NColor alone: `ncolor=on|off`** (x86 code, 2026-12-21; asked for by MSVC-2012-Decomp).

```sh
# everything for speed, the register allocator counting sizes; or only the second half, the rest as compiled
uv run tools/c2force.py --c2 17.00-x86 tests/data/c2f17/nc.c --func in3 --force speed:on,ncolor=off --run - -- /O2 /GS-
uv run tools/c2force.py --c2 17.00-x86 SRC --func F --force speed:ncolor=off -- FLAGS      # line: speed FUNC ncolor=off
```

The flag (TLS +0xdcfc in the x86-code c2, +0xdd08 in the x64-code one) is set in NColor's prologue (50e56839) and put
back where its two callers go on (dop2_GlobalRegAlloc 50e49285, EhgColor 50f068ac), so every way out of NColor
restores it. The report has a line for each: `ncolor=off: speed 1 -> 0 in NColor`, `speed is 1 again after NColor`.
`not reached`: NColor never ran for the function (/Od). Refused with a message on every other compiler, and with an
older c2trace.dll. **It is an experiment, not something a build does**, as the rest of this section says: a function
that needs it has another cause.

*What NColor reads the flag for* **[C]**: whether a value is folded (or rebuilt) at its uses instead of kept in a
register, step 6 of NColProcessCandidateRegion (50e57980; "Constants and recomputation" below). It folds when
`MdmDefCost(def) << 2*depth * definitions >= the uses' summed benefit`. For a load `mov r, [x+disp8]` used by compares:

| flag | the load costs | each compare gains | folded with |
|---|---|---|---|
| speed | 1 << 2*depth | 1 << 2*depth of its own block | 1 use |
| size | 3 (its bytes) | 1 (the disp8) | up to 3 uses |

(For size, NColor also adds to the benefit when the register found removes a copy, 2, and for some uses of eax: read in
the code, not measured.) So under size costs a load with three compares is folded and one with **four is not** (tests/data/c2f17/nc.c, `in3` and
`in4`). MSVC-2012-Decomp's proven functions (exact, forced or layout) agree: 9 runs of three compares on one memory
operand, none of four or more, and 18 runs of four or more on a register loaded just before.

*Who sets the flag* **[C: every reference to the TLS word in the x86 c2; T: traced]**:

| where | when |
|---|---|
| MscProcessPragstat 50e54516 | the function is read: bit 23 of its pragma word (/Ot, /Os, `#pragma optimize`). Not in a profile-use link, which keeps that bit at TLS +0x10704 (5102ad78) |
| PogoFunctionInit 50f75eb4 | a profile-use link, before the function's body: bit 0 of word +0x16 of its profile record |
| GetInlinee 50de3ad1, 50de3adf | set to the callee's own while an inline callee is read, then put back |
| dop2_GetInitialTuples, MSILReadProc, PogoCgExamineCallGraph | the start of a function, before the above |

Nothing writes it between lowering and the end of code generation, and nothing sets it per block: it is one flag for
the whole function. In real /LTCG:PGO links it was the same word at dop2_GlobalRegAlloc's entry, NColor's entry and
NColor's exit in every function traced. A profile acts inside NColor in another way, for speed only: the depth in the
formulas is then the scaled count of the block (NColBuildHotZones 5104f6df, PogoFgScaleCount: 0 to 7), which `counts`
gives as well. With it a load still costs no more than its first compare in the same block gains, so a second compare
keeps it in its register. TLS +0xdce8, which step 7 tests, is "optimised" (bit 21 of the pragma word), not "for size".

*LgoEvaluateZero (0x1006d150), the function it was asked for.* The original reads `[r+0x20]` again in each of a range
test's four compares (`cmp dword ptr [eax+0x20], 0x70 / 0x7f / 0x90 / 0x15f`) and has speed idioms everywhere. The
idea was: NColor ran with the flag off. It did not:

| build of the committed source | memory / register compares | instructions that differ, registers and slots left out | in the original's order |
|---|---|---|---|
| `/O2` | 0 / 186 | 667 | 1320 of 3353 |
| `/O2`, `speed ncolor=off` | 0 / 186 | 799 | 1366 |
| `/O1` | 0 / 186 | 1000 | 1316 |
| `counts` and `frame` lines | 0 / 186 | 620 | 1657 |
| the same, `speed on ncolor=off` | 0 / 186 | 771 | 1493 |
| all lines of docs/forced/1006d150.txt (with its `spill` lines) | 184 / 2 | 247 | 1852 |
| the same, `speed on ncolor=off` | 184 / 2 | 519 | 1265 |

The compares do not fold: the 46 loads with four uses have benefit 4 against cost 3 (`ncollog`). Everything else moves
away from the original, which has the choices of speed costs: 496 loads from the stack (speed 502, `ncolor=off` 458),
53 `lea r, [r*4]` (57, 40), 17 `add r, 2` (18, 6). What makes the original read the field again: an accessor
with `__assume` in the source, found later the same day (loadcse.md 9; no directive needed). Known then: the
same four memory compares stand in functions compiled for size as well (0x1019dfa0, 0x1019e9e0, 0x1021e6e0; the
last also keeps the value in a register in three loops), where neither cost explains them; a real /LTCG:PGO build of the same test, for speed or for size, written as a macro or as
inline functions, orders the compares as the original does (0x7f first, 0x70 in the cold part) and keeps the value in
a register; with a `volatile` field it reads memory each time and does not reorder. **[I]** the reads were not
made common before NColor in the original, a property of that expression in the source. `cse FUNC L<a>#k off` gives
exactly that shape in a function compiled for speed (`in4` of nc.c: one load of the symbol, four memory compares,
`mov ecx, 9`).

It holds on the function itself (measured by MSVC-2012-Decomp, 2026-12-22, its docs/forced/1006d150-reads.txt; their own
per-case comparison, registers and slots left out, so not on the scale of the table above): with only the counts and
frame lines, `cse .. off` at four sites of each of the 46 tests (184 lines) takes the difference from 601 to 158, with
184 of 184 compares in memory and no `spill`, `reg` or `tailmerge` line. Every one of the 1,362 cse sites off gives
1,303, so the original did make other reads common. Only the second-level load is repeated: `x->sym` is read once,
`->number` four times; LgoMakeFullRegMov (0x101a7da0) shows the same in its cold part. The
source that gives this is an accessor with `__assume`: with it the function compiles to the same bytes as with the 184
lines, and `x->sym` is not made common either, its reloads are deleted after allocation (loadcse.md 9).

**Frame alignment** (x86 only; `--force frame:align=on|off|pad`, 2026-12-18; `pad` 2026-12-19; `pad+callee` and
`pad-callee` 2026-12-23, 17.00 only; on cl 14.00 and 15.00 the first three: see "cl 14.00 and 15.00" below).
`frame FUNC align on` gives the function
the double-aligned frame: `push ebp / mov ebp, esp / and esp, -8`, locals addressed from esp, arguments from ebp.
`off` takes it away. 475 functions of the x86-hosted c2.dll 17.00.61030 start that way, most of them with no `double`
in sight. The decision is MdmDetermineDoubleAlignAndFpo (0x50e48f70 in the x86 compiler), which runs twice for a
function, before and after register allocation:

1. Nothing happens unless the function may drop its frame pointer (MdmCanUseFPO: `/Oy`, and no `_alloca`, `setjmp` or
   `__try`) and MdmCanDoubleAlign agrees.
2. A function with the hint bit (0x8000000 of FUNC+0xc0) is aligned at once. In a whole-program link the call graph
   sets the hint (CgHoistForceAlign, CgFinalDoubleAlignDecision: an aligned function's callers and callees), and with
   a profile the weights come from it (PogoReadDoubleAlignWeight). This is how a function with no doubles gets the
   frame, and no source or option of a single compile gives it.
3. Without the hint the function must be optimised for speed, and is scored: 3 x (conversions between floating and
   integer) + 8-byte locals + 8-byte arguments, each weighted by its block (10 per loop level). 250 or more: aligned.
   16 or more and no stack argument read: aligned. From 15 up with stack arguments read: the score is kept
   (TLS +0x11330) and register allocation decides; when it does not want ebp as a register it sets the hint, and the
   second run of the function aligns.

The line sets or clears the hint at the function's entry, and after MdmCanDoubleAlign it sets the weights so that
c2's own code takes the forced path (`off` zeroes them, so nothing is kept for register allocation either). The
events: `entered` at the entry (twice), then `applied` or `same` with c2's own answer and the score. A function that
only ever has `entered` never reached the decision: `on` is reported `refused` (no FPO is possible: `_alloca`,
`setjmp`, `__try`). A frame aligned for a local's own alignment (`__declspec(align)`, bit 8 of FUNC+0xc0) is another
decision: `off` is refused there. `on` works without `/Oy` and at `/O1` too (the hint passes those tests, as it does in
c2). Table key `force.frame`: the entry, the point after MdmCanDoubleAlign, the hint bit, the TLS words of `/Oy`,
optimising, speed and "stack arguments read", and the global that turns the weighing off.

Checked: `tiny` (two int arrays, tests/data/c2f17/al.cpp) gets `and esp, -8` at `/O2 /Oy`, `/O2 /Oy-` and `/O1`, and
the forced program prints the same; `dbl` (two doubles in a loop, aligned by c2 itself) loses it with `off`.
MSVC-2012-Decomp's LgoEvaluateZero (0x1006d150), compiled `/O2 /Oy-`: the prologue matches the original's to the frame
size, and 20% of its 3,353 instructions are the original's in order, from 6%.

**The padded frame: `frame FUNC align pad`** (2026-12-19). c2 has a second aligned outcome: no `and esp, -8`, but
the frame is rounded up so that the function's own stack arguments, the return address, the saved registers and the
locals come to a multiple of 8. When they do not, one unused 4-byte slot is added: a `sub esp` 4 larger, or
`push ecx` after the entry and `pop ecx` before the return when there is no `sub esp`. The MSVC-2012-Decomp session
found this from c2.dll's own code: 721 of its functions under 600 bytes that make a call have an unused top slot, and
86% of them reach a multiple of 8 that way; their notes read "reserves a stack slot it never uses". Their repro,
compiled `/O1 /Oy-` with `/GL` and linked `/LTCG`, gives `Tuple::AppendSdsuDst` (two pointer arguments in registers,
a call to a function with a `double` loop, called from a loop that has doubles too) the 22 bytes of the original at
0x10181380: `push ecx / push esi / push edi ... pop edi / pop esi / pop ecx / ret`.

Where c2 decides it (x86 compiler 17.00.61030, image base 0x50d60000):

1. Only in a whole-program link. CgFinalDoubleAlignDecision (0x50e48750) walks the call graph, callers first. A
   function all of whose callers are aligned already (their node info has bit 4: they have `and esp, -8` or are padded
   themselves), and that has at least one such call edge marked bit 5 of +0x1c, gets 0x400000 in its node's +0x104
   (and loses the "align yourself" bit 0x100000); each of its callers gets 0x200000 ("a callee relies on my
   alignment"). CgRecursiveNodeDoubleAlign (0x50f1b130) does the same for recursion. In a plain `/c` compile none of
   this runs, so a single compile never pads.
2. Lower reads the bit (at 0x50dcd38e) and sets FUNC+0x4c, the stack alignment at entry, to 8; StkSetStackAlignment
   (0x50e7c810) keeps the 8 instead of storing 4; MdmDetermineDoubleAlignAndFpo skips (at 0x50e49029) the weighing, so
   no `and esp, -8` unless the hint bit is also set.
3. MdmInsertEntryExit calls (at 0x50e7cfc9) MdmFixFrameAlignment (0x50ecb810) when the bit is set and the frame is not
   aligned at run time (FUNC+0x56 bit 0). That function adds the sizes up from FUNC+0x4c's 8 and, when the sum is
   4 mod 8, grows the frame (FUNC+0x80 and the `sub esp` operand) or inserts `push ecx` / `pop ecx`. It goes on only
   for a function with 8-byte data (the TLS word +0x11368, set by MdmComputeReferenceWeights) or with a call
   (FUNC+0xbc 0x4000) whose node has 0x200000. AppendSdsuDst is the second kind: node flags 0x600404.
4. The bit also changes calls: RdrEntry and RdrFunction (at 0x50e8152a, 0x50eae084) may reorder the stack parameters of
   a padded function and of every call to it (MscCanReorderParams), and MdmAlignCallTree (at 0x50dab4e0), run by Lower
   for a function with 0x200000, keeps the stack 8-aligned at its calls to padded functions with stack arguments.

`frame FUNC align pad` gives the function this outcome in a plain compile and under `/LTCG` alike. It does what the
node bit does without setting it: at MdmDetermineDoubleAlignAndFpo it acts as `off` (no `and esp, -8`); in Lower
and StkSetStackAlignment the stack alignment becomes 8; in MdmInsertEntryExit it calls MdmFixFrameAlignment itself;
and inside that call a function without 8-byte data is treated as having a callee that relies on the alignment.
Parameter order (step 4) is a line of its own, since it concerns the callers too: `conv FUNC params` ("Calling
conventions" below). The events: `entered` twice
(MdmDetermineDoubleAlignAndFpo), then `applied` with c2's own answer and the bytes added to the frame (0 when the sum
is a multiple of 8 already; the code then usually does not change), `same` when c2 pads the function itself, or
`refused` when the frame is aligned at run time (`__declspec(align)` locals) or the function has no 8-byte data and
no call (c2 never pads one). `on` and `off` are unchanged; `off` does not take away the pad c2 gives a function in a
whole-program link, as it never did. Table key `force.frame`, after the eight words above: the points in Lower,
StkSetStackAlignment and MdmInsertEntryExit, MdmFixFrameAlignment, its node test (0x50ecbb2e), and the TLS word of
8-byte data.

Checked: AppendSdsuDst in a plain `/O1 /Oy- /Gr` compile gets `push ecx` and `pop ecx` and is then the original's 22
bytes (only the call's target differs); under `/LTCG`, with the callee's loop changed to `int` so that c2 gives it
nothing, `pad` gives the same bytes, and on the original repro c2 pads it by itself (`same`). In tests/data/c2f17/al.cpp,
`two` (8 bytes of arguments, return address, two saved registers: 20) gets the slot at `/O2 /Oy`, `one` (16) is
`applied` with nothing added and no code changed; at `/O1 /Oy-` the saved ebp adds 4 to each, so `one` gets the slot
and `two` does not, and `dbl` loses `and esp, -8` and gets a frame of
the right size instead. The forced programs print what the unforced ones print.

**The callee flag: `frame FUNC align pad+callee` and `pad-callee`** (17.00 x86 only, 2026-12-23). A padded node also has
0x200000 or not ("a callee relies on my alignment": some function it calls is padded). Plain `pad` leaves that bit as it
is, which in a plain compile is clear, and only treats it as set inside MdmFixFrameAlignment. The bit has effects of its
own, so these two forms choose it. `+` sets it in the node and `-` clears it, both at the point in Lower, before the
function's own compile first reads it. Each place that reads it there reads the node of the function being compiled, so
no other function changes.

- `pad+callee`: c2 keeps the stack 8-aligned at each call. The pass that merges the `add esp, N` after cdecl calls (the
  test is at 0x50de07d3) no longer moves a clean-up whose bytes are not a multiple of 8 past the next call. Two calls
  with three arguments each get `add esp, 12` twice, not `add esp, 24` once; calls with two arguments are still merged.
- `pad-callee`: a function in which c2 counts no 8-byte data keeps its frame size, as MdmFixFrameAlignment then has no
  reason to round it. Its 8-byte locals are still placed from an 8-aligned stack. With 8-byte data it is the same as
  `pad`.

Which one an original has: `add esp` after each of several calls in a row points to `pad+callee`; a frame 4 bytes
smaller than `pad` gives points to `pad-callee`. The events are those of `pad`. For a function c2 pads itself the line is
`applied` when it changed the bit and `same` when it did not.

Checked: `pops` and `two` in tests/data/c2f17/al.cpp (the forced programs print what the unforced ones print), and four
functions of MSVC-2012-Decomp that no line gave before. With `pad+callee`, LurUnroll (0x100866b0, with its block order),
PogoPrepAddDataSet (0x10217580) and PogoPrepCopyDataSet (0x102187d0) are byte-exact; with `pad-callee` and one `prio`
line, PogoFgPropagateCountsRegion (0x1020d7c0) is.

**Where the pad goes: `frame FUNC align pad+untrained`** (17.00 x86 only, 2026-12-24; also `pad+callee+untrained` and
`pad-callee+untrained`). MdmFixFrameAlignment adds the slot in one of two places, by the word "8-byte data" (TLS+0x11368).
Set, and the locals would lie at 4 mod 8: it grows the frame and moves the locals down, so the unused slot is above them.
Clear: it only makes the `sub esp` larger, so the slot is below them and every local keeps its place. The word is
computed at the start of MdmInsertEntryExit by MdmComputeReferenceWeights (0x50e7d830): it is set when the references to
8-byte data weigh anything, and in a profile-use compile (TLS+0x10700 is 2) a reference weighs nothing in a block whose
count is 0. So in a profile-guided build a function the profile never saw run has its pad below the locals, although it
has 8-byte locals. `pad` in a compile without a profile always gives the other place to such a function.
`+untrained` runs c2's own routine once more in the profile-use mode just before MdmFixFrameAlignment; the counts are 0 in
a compile without a profile, and c2's code does the rest. (A reference to a structure of 16, 24, .. bytes sets the word
whatever the count.) Table key `force.frame_weights`.

Checked: `loc` in tests/data/c2f17/par.cpp, and in MSVC-2012-Decomp vector<bool>::erase (0x1023b280, `sub esp, 0x1c` for
0x18 and all else equal) and _Tree::erase (0x10240bb0), both byte-exact with this one line. All three functions there
with a slot below the locals (0x10239db0 is the third) are untrained in that project's function table.

**cl 14.00 and 15.00: `frame FUNC align pad`** (2026-12-19). Visual C++ 2005 (14.00.50727.762) and 2008 SP1
(15.00.30729.1, Spore's compiler) have the same machinery with every bit one lower. The call-graph node is SYM+0x88
and its flags are the dword at +0xb3: 0x200000 the function is padded (17.00's 0x400000), 0x100000 a callee relies on
the caller's alignment (17.00's 0x200000), 0x80000 the function aligns itself (`and esp, -8`). In a whole-program
link CgFinalDoubleAlignDecision (14.00 0x10b06b00, 15.00 0x51059120 in the 15.00 table's addresses) sets them as in
17.00, and the padded bit is read in the same four places:

| | 14.00.50727.762 | 15.00.30729.1 |
|---|---|---|
| Lower: stack alignment at entry (FUNC+0x48) = 8 | 0x10c3e690 (hooked at 0x10c3e6b3, esi = FUNC) | 0x51214322 (hooked at 0x51214345, edi = FUNC) |
| StkSetStackAlignment keeps the 8 | 0x10bed0b6 (hooked at 0x10bed0ca, edx = FUNC) | 0x5113bb5b (hooked at 0x5113bb6f, edx = FUNC) |
| MdmInsertEntryExit calls MdmFixFrameAlignment unless FUNC+0x52 bit 0 (aligned at run time) | 0x10c54038, call at 0x10c54045 (hooked at 0x10c54027) | 0x5122acb8, call at 0x5122acc5 (hooked at 0x5122aca6) |
| MdmFixFrameAlignment (`__stdcall`): goes on with 8-byte data, or with a call (FUNC flags 0x800) and the relies bit | 0x10c54070; data 0x10d0f870, flags FUNC+0xac, node test 0x10c540d7 (hooked at 0x10c540cf) | 0x5122acf0; data 0x512558bc, flags FUNC+0xb0, node test 0x5122ad50 (hooked at 0x5122ad48) |
| MdmDetermineDoubleAlignAndFpo: a padded node never gets `and esp, -8` | 0x10c58603 (hooked at 0x10c585f9, esi = SYM, FUNC at [esp+0x3c]; score 3*[esp+0x20] + [esp+0x1c] + [esp+0x10]) | 0x5122f7e1 (hooked at 0x5122f7d7, edx = SYM, esi = FUNC; score 3*[ebp-0x14] + [ebp-0x10] + [ebp-0xc]) |

What differs from 17.00: the 8-byte-data word is a global, not a TLS word; MdmFixFrameAlignment takes the FUNC on the
stack; the frame size is FUNC+0x74. And MdmDetermineDoubleAlignAndFpo is another function: the weighing, the hint
(here the node's 0x80000, not a bit of the FUNC) and the FPO decision are one routine, so 17.00's points 1 and 2 have
no counterpart. Instead a fifth point sits where it reads the node before the weighing: the SYM there is swapped for
one whose node has only the padded bit, so c2's own code skips `and esp, -8` as it does for a padded function. (`on`
and `off`: the next section.) `pad` gives the same events as on 17.00
(`applied` with the bytes added, `same` when c2 pads the function itself, `refused` with the reason), and works in a
plain compile and in an `/LTCG` link. The bytes added are c2's own count (FUNC+0x74): a function whose frame was
aligned at run time before (`dbl` below) can report 8 for a `sub esp` 4 larger than an unaligned frame would have.

A padded node also ends the weighing before its score is read, so a function c2 would have aligned (`c2's own:
aligned at run time, and esp, -8 (score N)`) or whose score of 0xf or more it leaves to register allocation (`c2's own:
a score of N left to register allocation`; register allocation can then keep ebp free and align after all) is
allocated as a function that never weighs: an `applied` line with `0 bytes added` can still change registers. The
fifth point reads that weighing's own tests (the FUNC's flags, the speed word, the score slots; `func7` and `dda` in
the table) for the report, and it changes nothing for a function that has neither 8-byte data nor a call, so a
`refused` line leaves the code as stock c2 makes it.

Checked on both builds (tests/data/c2force/frame.c, probe tests/probes/c2force_frame.py): at `/O2`, `one` (8 bytes of
arguments and the return address: 12) gets `push ecx` / `pop ecx`; `two` (16, esi saved) is `applied` with nothing
added and its code unchanged; `dbl`, which c2 gives `and esp, -8`, loses it and gets `sub esp, 24`; `leaf` (no call,
no 8-byte data) and `al16` (a local aligned to 16) are refused. Every forced program prints what the unforced one
prints. In an `/LTCG` link of frame.c with its driver (whose `main` aligns its stack), c2 pads `dbl` and `al16` itself
(`same`), and `pad` gives `one` and `two` their `push ecx` / `pop ecx`.

**cl 14.00 and 15.00: `frame FUNC align on|off`** (2026-12-19). On these builds MdmDetermineDoubleAlignAndFpo (14.00
0x10c57f80, 15.00 0x5122f170) does in one routine what 17.00 splits over two points: it clears the frame-pointer and
alignment bits, weighs the function (3 x conversions + 8-byte locals + 8-byte arguments), then tests in order: `/Oy`
(a global; without it only the hint goes on), the frame-pointer-omission conditions (`_alloca`, `setjmp`, `__try`,
over-aligned locals and the like), three speed gates (optimising, not disabled, optimised for speed; without them
only the hint goes on), the padded node (no alignment), the option word, the hint (the node's 0x80000: aligned), and
the score (250 or more, or more than 15 with no stack argument read: aligned; from 15 up: kept for register
allocation, where CmdSetDoubleAlignFlags in InitialSplitPoints aligns the function if ebp stays free). Aligned means
0x180 in the FUNC's second flags word (FUNC+0xb0 on 14.00, +0xb4 on 15.00). The routine runs twice per function, as
on 17.00.

The hint is a bit of the call-graph node, which other functions' compiles read too (the inliner), so the line does
not set it. Instead:

- point 8, the routine's entry (its stack argument is the FUNC), gives the function's SYM a stand-in node until the
  routine returns (an exit frame): for `on` a copy of the real node's flags with the hint, so c2's own code passes the
  `/Oy` and speed gates and aligns wherever its legality tests pass, as a whole-program hint makes it; for `off` a
  plain copy;
- point 7 (already there for `pad`) works out c2's own answer from the real node, the `/Oy` global and the three gates
  for the report, and for `off` makes the stand-in a padded node without the hint, so the routine returns before it
  aligns or keeps a score for register allocation;
- point 10, MdmInsertEntryExit's test before it takes the alignment away from a function with no locals on the stack
  (SYM+0x60 = 0) unless its node has the hint (14.00 0x10c53eb8, 15.00 0x5122ab38; ecx is the node): for `on` the
  register gets a hinted copy, so `on` keeps `and esp, -8` there too, as the hint does. Stock c2 never aligns such a
  function on its own;
- `off` also takes away the pad a whole-program link gives the function: point 3 puts back the 0 Lower leaves in an
  unmarked function's stack alignment (FUNC+0x48), point 4 stores the 4 an unpadded function gets, point 5 sets the
  run-time-aligned bit so MdmInsertEntryExit skips MdmFixFrameAlignment, and point 9, the join after that call (14.00
  0x10c5404a, 15.00 0x5122acca), clears it again. The node's padded bit stays set: the function's stack parameters
  keep the order MscMustReorderParamsForDblAlign gives a padded function and its callers (changing it would break
  calls compiled before). Only `off` touches the pad; `on` on a padded function is c2's own padded-and-hinted path.

Table key `force.frame.onoff`: `entry`, `join` [VA, the FUNC's register], `undo` [VA, the SYM's register, the node's
register], `aflags` / `abit` (the aligned bit), `lalign` (the over-aligned-locals bit of the first flags word,
0x20000000: such a function is aligned at run time on another path; `on` is `same` and `off` `refused` there, as on
17.00), `oy` and `gates` (`!` = must be 0). The events, per run of the routine: `entered`, then at its return `applied` or
`same` with c2's own answer (`off (score N)`, `aligned at run time, and esp, -8 (score N)`, `a score of N left to
register allocation`, `aligned, the call graph's hint`, `padded by the whole-program link`, `off: no /Oy`, `off: not
weighed, not optimised for speed`), or `refused`: `on` where c2 cannot drop the frame pointer (the alignment needs
it) or where its frame test or option word stops the weighing. `off` that took a whole-program pad away adds an
`applied ... the pad taken away` line from point 9.

Checked (tests/data/c2force/frame.c with framedrv.c, probe tests/probes/c2force_frame.py; every forced program prints
what the unforced one prints), on both builds at `/O2`: `tiny` (int arrays, no 8-byte data; c2 leaves it unaligned)
gets `push ebp / mov ebp, esp / and esp, -8` with `on`; `dbl` (c2's score 82, left to register allocation, which
aligns it) loses `and esp, -8` with `off` and gets `sub esp, 16`; `one` (no locals) gets `push ebp` / `and esp, -8`
with `on` (point 10); `two` with `off` is `same` and unchanged; `al16` is `same` / `refused` with its `and esp, -16`
kept. `on` needs neither `/O2` nor `/Oy` (the hint passes those gates in c2): on 14.00 `tiny` at `/O1` (`c2's own:
off: not weighed, not optimised for speed`) and at `/O2 /Oy-` (`off: no /Oy`; c2 then addresses the arguments from
ebx and pushes ebp after `and esp, -8`) is aligned too. In an `/LTCG` link of frame.c and framedrv.c on 14.00, c2 pads
`dbl` itself (`sub esp, 20`); `off` takes the pad away (`sub esp, 16`, the `applied ... the pad taken away` line), and
`on` aligns `tiny` there too.
hookchk checks points 8 to 10 with the others (below).

**hookchk of the frame points** (`c2force.py --hookchk`, function `frame_shape`; 14.00, 15.00 and 17.00 x86). Each
point must be the instruction its hook expects, read with the registers and offsets the DLL uses there, inside the
function the index names (when the index covers it; the table's builds always): 14.00 / 15.00 point 3 Lower's join
right after the padded path's `mov [FUNC+0x48], 8`, then a node read; 4 StkSetStackAlignment's join after
`mov [FUNC+0x48], edi` (with the padded path's `mov edi, [FUNC+0x48]; jmp` before it), then its flags test; 5
MdmInsertEntryExit's `test byte [FUNC+0x52]` whose `jne` goes past the padded node's `call MdmFixFrameAlignment` to
point 9; 6 the relies test right after `mov eax, [FUNC]; mov eax, [eax+0x88]`, with the 8-byte-data global and the
has-a-call bit read between MdmFixFrameAlignment's entry (`fix`, checked as an entry) and it; 7 the node read before the
weighing, with the padded test, the score slots and the globals of `dda` after it; 8 the routine's entry (the FUNC
read from the stack, the FPO bit and the second flags word cleared, the `/Oy` global, the gates and the
over-aligned-locals test before point 7, the aligned path's `or ..., 0x180` stored after it); 9 the join after
`call MdmFixFrameAlignment`, reading [FUNC]; 10 `test [node+0xb3], 0x80000` after `mov node, [SYM+0x88]; cmp; je`,
followed by the `and byte [FUNC+0x52], 0xfe` that takes the alignment away. 17.00 x86: point 1 MdmDetermineDouble
AlignAndFpo's entry (FUNC in ecx, the TLS word of stack arguments and the hint word cleared, the `/Oy` word read); 2
`test ebx, HINT` after `call; test eax, eax; je`, then the weights; 3 Lower's `test [edi+0xc0], HINT` after its node
test; 4 StkSetStackAlignment's `test byte [esi+0xc0], 8` after `mov [esi+0x4c], edi`; 5 MdmInsertEntryExit's node
read after `test byte [esi+0x56], 1; jne`, its padded path calling `fix`; 6 the relies test after `mov eax, [edx];
mov eax, [eax+0x5c]`, the TLS 8-byte-data word read before it. An entry point must also follow a return, jump or
padding. Checked: every point moved to the instruction after it, the one after that, the one before it and 0x40 on
(100 wrong addresses over the three builds) and every register of the 14.00 / 15.00 points changed (96) is reported;
the probe tries the next and the previous instruction of each point (the check `c2force hookchk frame points`).

Spore (15.00, 2026-12-19): 85 non-matching rows whose original's frame is 4 bytes larger than ours, or has a `push ecx`
/ `pop ecx` ours lacks (from compiling every row the project's notes call a frame difference), plus the rows the notes
name. Each was forced with `--force frame:align=pad` alone, against the original's listing: 26 closer, 17 unchanged, 27
further away, 15 refused (no 8-byte data and no call; the code then stays stock c2's), none exact. Each closer row
still differs in instructions (icount), so the pad is at most one of its differences. Derived on top of the pad
(`--derive` with the default kinds) against the default derive alone, six of the closer rows: 008024e0 37 against 43
differing instructions, 00a6d7b0 43 against 55, 00bc98f0 20 against 23, 00faf140 24 against 25; 00bdaea0 27 against 21
and 00bdc8a0 45 against 40 are worse with it. Most of the rows further away have `0 bytes added` (their frame was a
multiple of 8 already): the 4 bytes the original has more there are an element or a save, not the pad, and the pad
only changes registers (a padded function keeps the stack 8-aligned from its entry, which Lower uses, and a save that
c2 would push late moves into the prologue: 00a232a0's `push ebx`). Read `0 bytes added` as "not the pad" for that
row. Directives with `--derive` need the kinds named: `--force` alone turns the default derive off.

**Known problem: `spill` of a temporary that is an address** (17.00 x86, found 2026-12-18, not fixed). `spill`
takes the register away from a region and c2 then uses the value's home as a memory operand or recomputes it. For a
temporary whose value is a loaded pointer that the next instruction dereferences, c2 has no such path and the code it
emits is wrong, with every line reported `applied`. The smallest case found: function `v1` below, `/O2 /Gr /GS-
/arch:IA32 /Oy-`, `--force spill:t182` (t182 is `x->src->sym`, t184 the `field_20` read through it). The two loads
`mov eax, [eax+28h]` / `mov eax, [eax+20h]` both go and the four compares test eax, which still holds `x->src`.
`spill:t184` alone is right and is the form the original compiler chose 45 times in one function
(`cmp dword ptr [eax+20h], 70h` four times over). Until the hook refuses it: spill the value read through the
pointer, never the pointer, and compare the forced listing's loads with the unforced one's.

```
struct tagSYM { char pad_0[0x20]; unsigned field_20; };
struct Tuple { void *vt; Tuple *next; unsigned opcode; unsigned char kind; char pad[0x1b]; tagSYM *sym; int f2c; Tuple *src; };
struct tagBV;
void __fastcall FbvSetBit(tagBV *, unsigned long);
unsigned char __fastcall FbvTestBit(tagBV *, unsigned long);
#define IS_XMM(x) ((x)->kind == 1 && (((x)->sym->field_20 >= 0x70 && (x)->sym->field_20 <= 0x7f) || ((x)->sym->field_20 >= 0x90 && (x)->sym->field_20 <= 0x15f)))
void __fastcall v1(Tuple *t, tagBV *in, tagBV *gen, unsigned d, unsigned s1)
{
    for (Tuple *x = t; x; x = x->next) {
        FbvSetBit(gen, d * 4 + 3);
        if (IS_XMM(x->src) && FbvTestBit(in, s1 * 4 + 1)) FbvSetBit(gen, d * 4);
    }
}
```

### The prio derive (`tools/derive_prio.py`, 2026-12-18)

```
uv run tools/derive_prio.py --c2 17.00 SRC.cpp --func F --asm-vs ORIG.s [--then-reg] -- /O2       # x64 (or --image/--va)
uv run tools/derive_prio.py --c2 17.00-x86 SRC.cpp --func F --asm-vs ORIG.s -- /O2                # x86, a listing
uv run tools/derive_prio.py --repo ../MSVC-2012-Decomp 0x101f9720                                 # x86, that project
```

`prio FUNC VAR N` moves VAR to place N of its class in NColor's processing order (the array NColPrioritizeCandidates
returns; non-int and int candidates are two classes the DLL never mixes). The derive finds such lines from an
original. **The order it reasons with** is the binary's (ncolor.md 2 and its "Checked against the source"): six
lists, each sorted by NColColPriorityCompare (MSVC-2012-Decomp's forced 0x1018e350: higher priority first, then the
lower lifetime index), list 3's hottest int global moved into list 2 by NColMdAdjustPriority.

On each compile it reads which register each candidate got (c2ncol's trace, with the state point's non-int count
for the class split) and which one the original uses (x64metrics' register map, plus every minority pairing of the
aligned rows, so a value the majority vote hides is still seen). It proposes only the pairs whose relative order
decides a register: V wants W and H, processed before V, holds W over V's range: V before H, or H right after V
(a swap is one proposal that fixes both); V wants W, nothing before it holds W, and G after V holds or wants V's
present register: G before V. Proposals are ranked by the registers they fix, then by how near the pair is in the
source's order (same list, smallest priority gap: the moves a source edit can reach first). Each step compiles the
top 8 on top of the lines kept and keeps the closest (edits, mapcost, byte compare); when none is closer, the latest
line's place is tried one to three either way (a move that went too far). `--then-reg` runs the register search
(search64) on top. Each kept line is printed with what it overrides in the source's order, e.g. `s$1 (list 3, prio
216, index 5) before p$1 (list 3, prio 216, index 3): tied; the lifetime index decides`, or the priority gap and the
fewest appearances in one block that would close it, or "another list" (locality, constant definition, class: no
priority crosses lists).

**Probe** (`tests/probes/prio17.py`, both compilers): levers.cpp's swap1 against an original made by forcing s ahead
of p (tests/data/prio17): one line, edits 0, read as an index tie; offline, the binary's priority on the 2168 traced
priorities of tests/data/ncol (2155 equal, as ncolsim) and the comparator. Recovering forced orders on levers.cpp
(x64; a random later candidate forced ahead of an earlier one, 15 that change the code): 13 found exactly, 2 closer.

**Real cases.**

| set | rows | exact by prio alone | closer | notes |
|---|---|---|---|---|
| x64: the 123 register-differing rows of a retail game (the table under "Validation (x64)") | 123 | **56** | 45 | 46 of the register search's 59 matches with one line in 50 of 56 (118 reg lines -> 49 prio lines on those 46), and 10 rows the register search left (9 residual, 1 where no move helped); with `--then-reg` on the 54 rows neither matched: 3 more. Exact by the prio derive or the register search: **72 of 123** (59 before) |
| x86: MSVC-2012-Decomp's 531 open functions with a `regalloc:` note (the project's check) | 68 with shape <= 4 | **1** (0x101f9720, `prio _q$1 3`) | 13 (mapcost 0 in 7) | 463 differ in more than 4 instructions' shape (a source change first); in the 54 unchanged the order decides no wanted register |

Not reached: a register that no order gives (an argument or volatile register over a call, a window c2 steals), and
candidates whose lifetimes differ from the original's.

### Calling conventions: `conv CALLEE dead=K[,K] | sse | align | params`

2012 has no register conventions of its own (`pK=REG`, `flex`: refused). What `/LTCG` still does to a call of a function
in the same link: an argument the callee never reads is dropped (`dead=K`, K from 0 to 30: c2 keeps one bit an argument in a dword and looks at the first 31;
until 2026-12-24 the parser stopped at 9), and on x86 floating arguments go
in xmm0 to xmm3 and the result comes back in xmm0 (`sse`). The line is for every call to CALLEE in the compile. A
callee that really ignores the argument runs the same with `dead=` (test `cv`). After `sse` the caller disagrees with a
callee compiled on its own, so `--run` is only meaningful when the callee takes that convention too.

MscRemoveDeadArgument's first argument is the function, not the call: it names the placeholder symbol it creates from
it. Given the call it read garbage there and c2 crashed later, in unrelated code, in some files only (fixed 2026-12-17).

**The parameter order of a padded function: `conv FUNC params`** (x86, 2026-12-24). In a whole-program link a function
whose callers keep the stack 8-aligned (the padded frame, call-graph node bit 0x400000) also gets its stack parameters
in another order: those of 8 bytes, or of a structure whose size is a multiple of 8, go last, where the stack is 8-aligned,
each group in its own order. RdrEntry does it for the function (at 0x50e81523) and RdrFunction for the arguments of
each call to it (0x50eae069), both on that bit and MscCanReorderParams (0x50e5d870: not with variable arguments, not for
a function code outside the link may call). A function `f(iter first, iter last, iter dest, tag)` with 8-byte iterators has the
4-byte tag in the first stack slot, and every other parameter 4 higher than its declaration says. No source gives this
and keeps the decorated name.

The line does both sides at once: FUNC's own parameters when FUNC is compiled, and the arguments wherever it is called
in the compile. The events say which (`its own stack parameters`, `the arguments of calls to it`). It leaves the frame
alone: give the function being compiled `frame FUNC align pad` as well when its frame has the pad. A function that calls
a padded one needs only the callee's line for the order of the arguments. In a plain compile c2 marks every function as
callable from outside; the line passes over that mark there, and is refused in an `/LTCG` link, where the mark is true, and
for variable arguments. The file's functions agree with each other afterwards (tests: `ord`, `ordc` in par.cpp run the
same); a caller in another file would not. Table key `force.conv_params`.

Checked on seven functions of MSVC-2012-Decomp with the tag or the count first: byte-exact are 0x10228510 and
0x102285b0 (`params` for the function and its callee, `frame align pad`), 0x10228540 and 0x102285e0 (`params` and the
block order 0,2,1,3). 0x1023bb70 is down to 3 bytes (the places of two locals); in 0x10239db0 the parameters and the
frame agree, 0x10239e40 inlines other calls than the original: source questions.

**An aligned callee: `conv CALLEE align`** (x86, 2026-12-23). A padded function (`frame FUNC align pad`) needs its callers
to call it with an 8-aligned stack. The whole-program link marks its call-graph node (0x400000) and each caller's
(0x200000). Lower then runs MdmAlignCallTree on the caller: at a call that is an argument of another call, the bytes
already pushed for the outer one may leave the stack at 4 mod 8, and MdmAlignCall (0x50dab4b0) puts `sub esp, 4` /
`add esp, 4` around the inner call, in the end `push ecx` / `pop ecx` (or 4 more in the `add esp` of a cdecl call).

```
push 0
push ecx                 the padding
xor  edx, edx
call OmpLibHelper
mov  ecx, eax
call MakeUserAddr        the padded callee
pop  ecx
push eax
call ChangeToCall
```

A callee in another file has no node to mark. So the line sets the caller's bit at MscRemoveDeadArguments' entry, and at
MdmAlignCall's entry it does for CALLEE what that function does for a marked one, with c2's own routine (0x50dab620). The
caller must be aligned itself, or there is nothing to keep: give it `frame FUNC align pad` or `on` as well. With `on`
Lower takes the stack as 8-aligned, as it does when the call graph gives the hint. The caller's bit also has the effect
of `pad+callee`: clean-ups of successive cdecl calls stay apart.

That routine also makes a temporary, set by the `sub esp` and read by the call, to keep the two in order. In an
`/LTCG` link it gets no register. In a plain compile it did, and the caller saved a register it never used. The line
takes the temporary out again. `sub esp` and the call are still ordered, since both name esp.

Which callee: the one whose call the `pop ecx` (or the larger `add esp`) follows. An inner call among its own
arguments, as OmpLibHelper above, is inside the pair and needs no line.

Checked: `nest` in tests/data/c2f17/al.cpp, and OmpDoReduction (0x101d8b30) of MSVC-2012-Decomp built with `/LTCG` with a
padded callee in the same file, which has the same code. Fourteen of its functions that no line gave before are
byte-exact: 0x1006f750, 0x100e8a90, 0x100f34f0, 0x100f3530, 0x101167f0, 0x10195d00, 0x101d7c20, 0x101d8b30, 0x101d9890,
0x101f2760, 0x101f27f0, 0x101f2930, 0x10233cc0 and 0x10238fd0.

### Shrink-wrapping: `shrinkwrap FUNC off|on`, `shrinkwrap FUNC REG entry` (x86, 2026-12-20)

c2 may save a callee-saved register later than the function's entry: past an early return, on the one path that uses
it (the "delayed push", `push esi` after a `test; je` whose target has a `ret` of its own). The line forces where:

```
shrinkwrap FUNC off           every callee-saved register saved at the entry, as c2 does when it does not shrink-wrap
shrinkwrap FUNC REG entry     REG (ebx, esi, edi, ebp) saved at the entry; the others where c2 puts them
shrinkwrap FUNC on            a check, nothing forced: `same` when c2 shrink-wraps FUNC, else `refused` and c2's reason
```

`--force shrinkwrap:off`, `--force shrinkwrap:esi=entry`, `--force shrinkwrap:on`. Saving a register at the entry is
always correct (the epilog restores it), so `off` and `REG entry` are never refused; they are `same` when c2 saves at
the entry already. `on` cannot be forced: every test c2 makes before it shrink-wraps guards something its code relies
on (below).

**Where c2 decides** (x86 compiler 17.00.61030, image base 0x50d60000):

1. MdmGenProlog (0x50e7d0e0) calls MdmCanShrinkWrap (0x50e7dd70) for the function. Its answer is 0, and every register
   is saved at the entry by SaveCallees (0x50e7d7b0), when, in this order: the function is not optimised (TLS+0xdce8,
   the word that also gates loop recognition, is 0); FWvmSafe (0x5117f178) is set; **the stack alignment at entry,
   FUNC+0x4c, is above 0** (0x50e7dd98: 8 when the whole-program link pads the frame, "Frame alignment" above, or
   `frame FUNC align pad`); an exception-handling frame (FUNC+0xbc bit 0x4000000); FUNC+0xc0 bits 0xc00000; FUNC+0xbc
   bits 0x801800; bit 0x400 of the function symbol's +0x20; bit 31 of FUNC+0xc0; a buffer the /GS cookie guards
   (FUNC+0xbc 0x200000, with /GS on for the module); a local aligned beyond 4 bytes in a frame not aligned at run time
   (FUNC+0xc0 bits 8 and 0x100, FUNC+0x56 bit 0 clear). The DLL reads the same fields and names the first test that
   fails in the `refused` / `same` events.
2. Otherwise MscShrinkWrap (0x50edce30) places the registers. MscSWGatherLiveness marks where each register is used,
   MscSWReachOut / MscSWReachIn spread that over the flow graph, and MscSWSaveRestoreLoc (0x50e498f0) makes, per
   register, a list of save locations (the first blocks on each path that use it, or the arcs into them) and a list of
   restore locations; MscExpandSaveLoc / MscExpandRestoreLoc widen them until they are consistent. A save in the
   entry block goes after its first instructions (FUNC+0x90 has the register's bit); a register with saves and no
   restore (its saves reach no return) is not saved at all. Registers with a location get their bit in FUNC+0x8c, and
   SaveCallees saves the rest at the entry.

**What a profile changes.** On x86 nothing in the gate reads the profile (the x64 compiler's MdmCanShrinkWrap does:
it refuses while the profile is being collected, TLS+0x1073c == 1, and in functions not compiled for speed). The
placement reads no block counts either. What changes under a profile:

- the registers. With `counts` the register allocator weighs blocks by their counts, so another register is used on
  the late path and the late save moves with it. GoptSingleUseCpropDef (MSVC-2012-Decomp 0x101a7ba0, `/O1`): plain,
  ebx and edi are saved in the entry block and esi late; with `counts entry=1000 fill L2=1/999`, esi and edi in the
  entry block and ebx late (FUNC+0x8c 0x190 both times, FUNC+0x90 0x110 against 0x180). The original saves all three
  at the entry: its frame is padded (`frame align pad` makes it `layout`, the marker the project has).
- one profile-only path: in a profile-use compile (TLS+0x10700 == 2, at 0x50edcf20) MscShrinkWrap first asks
  PogoOptEntryExitTrace (0x50f85f20; PogoOptSESETrace 0x50f87720) for the hot path from the entry to the exit. When
  that path holds at most 15 instructions and one call, carries at least 40% of the entries, and the function is
  compiled for speed, PogoOptTailDuplicate (0x50f88750) gives it its own copy of the blocks it shares, so that the
  saves can be placed off it. It did not fire in our tests (`counts` on tests/data/c2f17/sw.c's `early` with the
  early return hot or cold: PogoOptSESETrace stops at its side-entry test); `shrinkwrap` does not force it.

So an original that pushes everything in its prologue where a plain compile delays a push usually had a padded frame:
try `frame FUNC align pad` first (it also explains a `push ecx` / `pop ecx` slot the original has); `shrinkwrap FUNC
off` gives the prologue saves without the pad, and `REG entry` one register only.

**Points** (table key `force.shrinkwrap`): `prolog` MdmGenProlog's entry (`entered`); `gate` the instruction after
its `mov ecx, ebx; call MdmCanShrinkWrap` (FUNC in ebx, the answer in eax: `off` sets it to 0); `locs` the
instruction after MscShrinkWrap's call of MscSWSaveRestoreLoc (FUNC in esi, the save lists at ebp-0x68 and the restore
lists at ebp-0x8c, indexed by register number, 4 ebx, 6 ebp, 7 esi, 8 edi): `REG entry` empties REG's two lists there,
on every round of the expansion loop, so MscShrinkWrap places nothing for it and SaveCallees saves it. `tls` and `glob`
are the words the DLL's copy of MdmCanShrinkWrap's tests reads (the optimising word, the module, the /GS word, the
registers MscShrinkWrap places; FWvmSafe and the two /GS globals). `c2force.py --hookchk 17.00-x86` checks the three
points' shapes and that MdmCanShrinkWrap still makes those tests in that order; the probe moves each point to the next
and the previous instruction and expects a report.

The events: `entered FUNC shrinkwrap`, then for `off` `applied (c2's own: shrink-wrapped)` or `same (c2's own: every
register saved at the entry: REASON)`; for `on` `same` or `refused (REASON)`; for `REG entry` `applied (c2's own:
saved at N place(s)[, one in the entry block after its first instructions], restored at M)`, `applied (c2's own: no
save at all ...)`, or `same` (c2 saves it at the entry, or the function is not shrink-wrapped). A line whose function
MdmGenProlog never asks about (only `entered`) is `same`.

Tests (tests/probes/c2force17.py, tests/data/c2f17/sw.c): `early` at `/O2` saves esi and ebp after its early return
and ebx in the entry block; `off` and `esi entry` apply, change the code and run the same; `on` is `same`; with
`frame:align=pad` before it, `on` is refused (the frame is aligned to 8); al.cpp's `dbl` (`/O2 /Oy`, aligned by c2
itself) refuses `on`.

MSVC-2012-Decomp (2026-12-20, its origin/main): the 162 open functions whose notes mention a callee-saved register
saved, pushed or preserved somewhere else (a text search; 113 of them save another set of registers in the prologue
than the original), each compiled with its own flags, once with `shrinkwrap off` and once with `frame align pad`
alone. `off` was applied in 159 and `same` in 3. Against the original, by the project's own check: **4 byte-exact**
with `off` alone (0x10136930, 0x1013a890, 0x101dcd70, 0x10212060; the first three also with `pad`), 9 more differ
only in block order, and `prove_layout.py --with shrinkwrap:off` proves all 9 (0x10044ac0, 0x10098e40, 0x1009c020,
0x100a8b70, 0x100fa2f0, 0x10178a60, 0x1018a640, 0x10191530, 0x101942a0); 59 closer (fewer differing rows), 72
unchanged, 18 further away or as far. `pad` alone: 3 exact, 2 layout, 76 closer, 37 unchanged, 44 further away or as
far (it also adds a slot where the original has none, and moves registers). 65 of the 113 get the original's prologue
saves with either line; the rest differ in which registers the function uses at all (a register-allocation question).
The functions the request named: 0x10048ab0 gets the original's `push ebx` (13 differing rows against 17; block order
and an argument register left), 0x1019f360 its `push edi` (21 against 23), 0x101dcd70 exact, 0x102371c0 unchanged
(the original saves ebx, which ours never uses), 0x101b5fe0 (CgAddVirtualCallee, `// build: ltcg`) gets its
`push esi` back with `pad` alone (of the request's `counts` + `speed off` + `pad`, `pad` moves the push), and
0x101a7ba0 is proven with its marker's order and `frame align pad`.


### Constants and recomputation: `recalc`, `recalcload`, `ncollog`, k-names (x86, 2026-12-20)

```
recalc     FUNC VAR on|off           # NColor's size tests: VAR's region rebuilt at each use (on) or kept in its register
recalcload FUNC VAR[#k|@POS] on|off  # one reload of a spilled value: rebuilt from its definition (on) or loaded (off)
ncollog    FUNC                      # list: every region's register, benefit, recalculable flag, cost, step 6 / 7 answer
spill / unspill / reg / prio FUNC k<value> ...   # a constant's lifetime: k0, k-1, k1357 or k0x54d (one definition
                                                 # whose source is that immediate); `ncollog` prints `t693 (k1357)`
```

**Where the constant's register is decided [C]** (x86 c2.dll 17.00.61030, base 0x50d60000). Globregs makes each constant
a lifetime of its own before NColor (CmdIdentifyImmedCandidates 50e31a30, an `OPENTERLOAD k0 <- 1357` per constant at
the entry); from then on it is a variable with one definition, and NColProcessCandidateRegion (50e576e0) decides per
region:

1. *step 6* (50e57980..50e579d8): a recalculable region (one definition NColMdIsFoldableDef / NColCanRecalc accept:
   a constant, `lea r,[d*4+2]` of a register value) whose `MdmDefCost(def) << 2*depth * nDefs` is not below its
   use benefit is folded (NColFoldAwayRegion 50eb8560: the immediate, or the lea, at each use). With full cover and
   no optimisation it goes to the cold path 510501c7 instead. A use that cannot take an immediate (`cmp word [m],
   k0` has no imm16 form here) makes the benefit INF: never folded.
2. *step 7* (50e57a90..50e57ac6, in an optimised function: TLS dce8 != 0; for speed, dcfc != 0, a definition that reads
   memory only when the region has one use): a kept region that will have loads is weighed
   again: MdmDefCost times the definitions' and loads' count against NColBenefitOfUsesInRange (50eb37a0) summed over
   its ranges; `cmp eax, ebx; jl` keeps, else fold. This is the test that folds most constants under /O1: a constant
   whose register is lost at a call (eax..edx) costs a reload after it. ncollog prints a `step 7` row for each.
3. A reload of a spilled value is rebuilt from its definition where NColLoadCanBeRecalcd (50eb3860; ecx = lifetime,
   edx = the NCOLLOAD, [esp+4] = the definition) returns 1. It is a legality test only (no cost): NColMdLoadCanBeRecalcd
   (50eb3b00), the instruction at the load not defining an unallocated candidate, each register source having a
   register at the load (NColGetPhysregAssignedAtAppear 50eb3f70, not NColInSpillRange 50eb4410, else
   NColCanExtendAlreadyProcessed 50eb4480), HasLoadAtPoint, flags 8, the try region. NColCalcFixupCodeForLifetime
   (50e586cb, 50e58783) marks the load (`+0x1c |= 4`) on 1.

**The lines.** `recalc` hooks step 6 at the existing register point (50e577bb: the benefit word is set to fold or
keep) and step 7 at 50e57ab9 (the use sum, in ebx); it is refused for a region c2 does not consider recalculable (the
reason is printed), `same` where c2 already answers so, and a region with no register cannot be kept (refused
`no-register`: `reg` / `prio` first). `recalcload` hooks NColLoadCanBeRecalcd's entry and return: `off` turns a 1 into 0
(always legal: the value is in its home); `on` never overrides a 0, it reports which of c2's tests failed (`source
_d$1 has no register at tuple 497`), so the lever is the source's register (`prio d first`, `reg`, `unspill`). `#k`
counts the loads asked about (one load may be asked several times), `@POS` names the load's tuple (hex, as printed).
k-names work with reg, spill, unspill, prio and recalc (the guard that gives a region asking twice its register back
is now per region, so `spill k0` takes the zero from every region that does not need it).

**Probe** (`tests/probes/c2force17.py`, k.c and rl.c): kc's 0x54d folded, its zero kept, kd's 0x5bb kept over a call
(step 7), kz's zero spilled, a refused `recalc on`; rl's x = d*4+3 reloaded at every, the second and one named load,
and a refused `recalcload on` with its reason. Each changes the code and the program prints the same.

**MSVC-2012-Decomp (2026-12-20).**

| function | forced | left |
|---|---|---|
| 0x10215e90 PogoOptShouldSeparateDeadTrace (`// build: ltcg`, /O1) | `spill k0`: 46 differing lines -> 38, the entry is the original's (`and [ebp-0x14], 0`, `xor ebx, ebx`), 771 bytes (781) | the zero comes back as `xor edi, edi` in the label loop: `cmp word [eax+0x24], k0` (line 28, `SepOffset(sw)`) has no immediate form here, so the region asks for a register (INF); the original loads the word (`movzx eax, word [ecx+0x24]; test ax, ax`) and never compares memory with the zero. A source shape, not a NColor choice (a named `unsigned short` local alone does not change it) |
| 0x10197990 FgTailMergeWithoutCheck (/O1) | `recalc k0 on`, `prio k1357 first`, `reg k1357 ebx`, `reg t esi`, `reg p edi`, `reg k1467 edx`: 0x54d in ebx for the whole function as in the original, `mov edx, 0x5bb` at the entry; 112 differing lines (163) | the original derives 0x5bb as `lea edx, [ebx+0x6e]` and ours as `lea ebx, [edx-0x6e]` the other way round: **[I]** LateGlobalOptimize's SSA peepholes (immcand.md 7.3; PpSsaAddImmed 50e3c020) write a constant defined after another as that one plus a delta, so the base is the constant whose `mov` comes first at the entry: the original's source defines 0x54d's first, ours 0x5bb's (an `order` line at the entry, or the comparison order of the first test, is the next thing to try). The block order (three cold opcode-range tails) is unchanged |
| 0x1006d150 LgoEvaluateZero (/O2, docs/forced/1006d150.txt) | `recalcload` on the D = d*4 reloads: every one is refused `source _d$1 has no register at tuple 497` (d's lifetime be..fae is cut into partial covers 393..80e); with `prio d first` and `prio s1 first` added each keeps one register for the whole function and the D regions rebuild: `lea r,[r*4+k]` 59 -> 71 (original 66), `lea r,[r+k]` 149 -> 129 (135), 6542 bytes (6626 before, original 6774) | the 125 earlier lines were derived for the old allocation; derive again on top of the two prio lines. Which path makes the per-use `lea` **[C]**: probes on NColFoldAwayRegion's four call sites in that compile: all 57 folds come from step 6 (50e579d8), none from 50e57d68, NColFoldRecalcs (50f0e788) or NColSpillAllocatedReg; `recalcload ... off` on the D temps finds 6 rebuilt loads (t4640) and takes the lea count only 71 -> 70. So it is neither NColFoldRecalcs (its cost rule, uses against loads, refuses D's regions) nor reload recalculation. **[I]** The IL computes d*4+k at most uses itself (the `D` macro), and those are `lea` only while d has a register there |

### NColor step by step: `ncolsteps` (x86, 2026-12-26)

`ncollog` says what each region got; it does not say what a step did to the values allocated before it. A partial cover, a
stolen window (NColTryToImproveAllocation) or a freed register (NColMakePhysregAvail) changes another value's regions, and
that value's load then lands in another block. `tools/ncolsteps.py` logs those changes:

```
uv run tools/ncolsteps.py f.cpp --func f --directives F.c2force --keep K -- /O1     # every loss (the default view)
uv run tools/ncolsteps.py --log K/forced/c2trace.log --func f --at 1a2-1b0 --before 'p$1@19c'   # who held what there
uv run tools/ncolsteps.py --log K/forced/c2trace.log --func f --value 'p$1'          # one value's pieces and changes
uv run tools/ncolsteps.py --log K/forced/c2trace.log --func f --blocks 40-60         # the flow graph of these lines
```

A step is one region at the register point (50e577bb). Before each step the DLL compares every lifetime it has seen with
what it was at the step before (register, ranges, loads of each region) and prints the ones that changed, so a change
belongs to the step printed before it; what the last step did is not logged. The flow graph comes once, before the first
step. Sources **[C]**: TLS f610 block records (0x34 bytes: +0x24 first tuple, +0x30 hot trace), f614 BLOCKs by number
(BLOCK +0x17c number, +0x190 count), f61c tuples, f630 the ranges of a partial cover. The directive line is
`ncolsteps FUNC` (nothing is forced); on other builds it is `bad`. "Nobody held" in `--lost` counts the values of the log
only: a register that a call destroys there is listed as well.

A whole-program build (`/GL`, linked) is not compiled by the tool itself: add the line `ncolsteps FUNC` to the directives of
your own forced link (`prove_layout.compile_ltcg(repo, path, lines, keep)` returns the log), save the log and read it with
`--log`. On RdrFunction (9,827 bytes, 138 directive lines): 696 steps, 509 values, 660 blocks, 2,935 rows, none cut, and the
traced link took seconds.

**`spill VAR` can cost a neighbour its register** (reported from RdrFunction, 17.00 x86, not reproduced on our probes): the
line clears the pick of a region, c2 goes on to NColTryToImproveAllocation / NColMakePhysregAvail for it, and these may
take a register from an allocated value although others are free. A report with an applied `spill` line ends with a note
that says so. A spilled value may also come back in pieces: in rl.c `spill _t$1` gives edx for one tuple and edi from the
loop on.

The report on cl 17.00 ends with a summary: how many lines applied, each one refused or not reached, and PROFILE DROPPED
when the counts of a `counts` line do not fit the flow graph.

### Every kind on the two compilers

"run" = in `tests/probes/c2force17.py`: the line applies, the code changes and the forced program prints what the
unforced one prints.

| kind | x86 | x64 |
|---|---|---|
| layout, speed, order, hold, swap, spill, unspill, prio, reg, corder, csplit, cjoin, sswap | run | run |
| frame align | run | no such frame |
| shrinkwrap off, REG entry | run | not ported (the x64 MdmCanShrinkWrap has other tests) |
| cse, copyprop, ftail, tailmerge, codemotion, inline yes / no, conv dead= | run | run |
| speed ncolor=on / off | run | not ported |
| slot | run (through sswap) | run (through sswap) |
| cwidth | run | applies and changes the code (colours64.cpp), not run |
| conv sse | applies; by hand against a callee written for xmm0: same output | no such convention |
| conv align | runs | no such padding: refused |
| fpreg | run, `/arch:IA32` | no x87 code |
| recalc (steps 6 and 7), recalcload, k-names | run | not ported |
| headmerge | run | run |
| crossjump | no site c2 itself takes in our test sources (0 of 647) | run |
| blockmove | run | no site c2 itself takes in our test sources (0 of 324) |
| scratch | no scratch registers on 17.00: temporaries are allocated as variables are, `reg:tN=REG` | the same |
| riscify, conv pK= / flex, pad | 13.10 only; none on 17.00; a test line | the same |

Names: on x86 `s` and `_s` are the same variable; a C++ callee of an `inline` line needs its decorated name
(`?sq@@YAHH@Z`); on x64 a register can be given by any width's name (`esi` is rsi). `--force 'reg:*=REG'` logs every
value's name, temporaries included. A region that asks for a register again after `spill` took it away keeps it (its
instruction cannot do without one; denying it twice crashed c2).

### `names`: every name a line can use, in a fixed form (2026-12-30)

A header that changes renumbers the front end's names in every later function (`_old$1$3617` becomes `$3639`, `t307`
becomes `t339`), and a directive file then names things that are gone. `names` lists what the lines of one function can
name, for the build the other lines give, so the names of two builds can be paired by position, web and tuple range:

    uv run tools/c2force.py --c2 17.00-x86 SRC --func F --force names: [--directives FILE] -- FLAGS
    uv run tools/prove_layout.py 0xVA [0xVA ..] --names          # a `forced` marker's own order and lines

    # names _cyc5: 6 frame element(s), 20 register candidate(s); webs and tuples in hex
    frame _b$2999 8 4 @0                 frame NAME OFFSET SIZE @INDEX
    cand _n$1 1 5 e ecx #1               cand NAME WEB FIRST LAST REG|spilled #K

`frame`: one row per stack element the frame packer placed, in its element order (`@INDEX` is what a slot line's
`@IDX` takes); NAME as `slot`, `sswap` and `corder` take it; OFFSET after the lines' own slot moves; two elements may
share an offset. `cand`: one row per region NColor allocated, in the order it took them; NAME as `reg`, `spill` and
`prio` take it; WEB is the lifetime's number, FIRST and LAST the region's first and last tuple; the register is the
one the region had after the lines' own `reg` and `spill` lines (a later step, NColTryToImproveAllocation, may still
move it); `#K` is the row's place among the rows of that name, as `reg F NAME#K REG` counts. A lifetime in several
regions (a split, or the rest of a spilled value) has several rows with one web. The head line always comes; an empty
list comes with a `# note:` that says why (`no frame list`: the packer placed no element, so no slot line can name
one).

**Lines that did not apply (2026-12-30).** The listing is of the build the given lines give, and a line the forced
compile refuses or does not reach changes nothing: the listing is then of the build without it. It says so, with one
`# note:` per such line under one that counts them, and one when c2 dropped the profile:

    # note: 2 of 9 line(s) did not apply: these are the names of the build without them
    # note: refused: prio _f t1135 last   (_f prio t1135: missing (no candidate of that name))
    # note: not reached: reg _f t1151#1 eax
    # note: PROFILE DROPPED: the counts do not fit the function's flow graph, so c2 compiled it without them

The statuses are the forced compile's own (the `# SUMMARY` lines of a plain run), with one difference: an `order` /
`hold` line the DLL logged no event for is checked against the picks of its region. If the region issued the chain's
nodes in the chain's order by itself there is no note (the plain run calls it `not reached`); if the function has no
such region, or the region no node of that lex, the note says which. No note at all: every line applied or was `same`.

**Renaming a directive file after the names moved: in stages.** Some lines create the names other lines use: a `prio`
or `spill` line that takes a value's register away makes its home (`tv1135`, an element a `slot` line then names) and
splits a region (one more `cand` row). With stale `reg` / `prio` / `spill` lines the listing is of a build without
those elements, so the old and the new listing differ in their counts although the function did not change. The order
that works:

1. List the stock build on both trees (`--force names:` and nothing else; `prove_layout.py 0xVA --names --force names:`)
   and compare the counts. Equal: the function's frame and candidates are the same, only names moved; go on. Not
   equal: the change reached the function itself (an element that shares a colour or is never referenced can come or
   go without a byte changing), and the `slot` / `corder` lines need a new derive.
2. List both trees with the lines that use no name (`layout`, `frame align`, `speed`, `counts`): they change the
   candidates' order and registers. Pair the `cand` rows (same WEB and `#K`, then FIRST and LAST) and rename the
   `reg`, `prio`, `spill`, `unspill`, `recalc` and `recalcload` lines.
3. List the new tree again with those lines added: no `# note:` should be left for them. Pair the `frame` rows of
   this listing with the old tree's full listing (by `@INDEX` when the counts agree, else the k-th row of each stem)
   and rename the `slot`, `sswap`, `corder`, `cwidth`, `csplit` and `cjoin` lines.
4. List once more with every line: no `# note:` means the listing is of the proof's build. A line that names things
   by number (`layout`, `counts`, `order`, a flow site) can still be stale with every name right: `numbers`, below.

**The order inside one compile, and what a refused `layout` or `slot` line means (2026-12-30).** c2 does these in a
fixed order, and the DLL applies each kind where c2 decides it: NColor's registers (`reg`, `prio`, `spill`, `unspill`,
`recalc`, `recalcload`), then the frame packer (`slot`, `sswap`, `corder`, `cwidth`), then the tail merges and cross
jumps over the final code (FgDoLateFlowOpts, which compares registers and displacements), and only then the layout
(dop2_FinalFlowOpts, after its FgDoLateFlowOpts): the blocks `blocks:` and `numbers` list are cut from the finished
instruction list at that point. The log has them in that order (`web` rows, `elem` rows, `block` rows). So:

- every other line can change the number of blocks a `layout` line sees (two tails that are equal with one set of
  registers or offsets are one block, and two with another), and a layout line changes no name: no frame element and
  no candidate exists because of it;
- `tvN` is the home of the temporary whose candidate is `tN` (one number, the temporary's own, which a changed header
  moves for both alike), and it is a frame element only in a build that leaves that value without a register. A
  variable's home is the same: there when the lines spill it. So `slot F tvN ..` refused `no frame element of that
  name` with the candidate `tN` in the `cand` rows means the register lines did not do here what they did in the build
  the file was written on;
- a line can apply and still be wrong: a stale `t1135` may be another value's name in the new tree, and a `#K` may
  count other rows. No note comes for that. The check is step 2's pairing done for every `cand` row, with the
  registers: the new tree's listing under the renamed `reg` / `prio` / `spill` lines must equal the old tree's full
  listing row for row (WEB, FIRST, LAST, REG or `spilled`, `#K`). The first row that differs names the line.

Both listings say so under their notes: after a `layout` line refused `no such block`, `# note: layout F: N block(s)
where the layout is read, which is after the registers, the frame and the tail merges ..`, and after a slot line
refused for a missing element, `# note: slot: a value's home .. is an element only in a build whose reg / prio / spill
lines leave it without a register ..` (crates/force17/src/cli.rs). A `layout` line is therefore renamed last (step 4):
list `numbers` with every other line applied and without the layout line, on both trees; equal block rows (LINE,
INSTRS, END, TARGET) mean the old ORDER still holds, and rows that differ are renumbered from those columns.

It is not a kind of the DLL: the driver (crates/force17/src/names.rs) adds two lines the DLL refuses before it changes
anything, `slot F no!such!element 0` (answered with the element list) and `reg F * no!such` (answered once per
region no other reg line named; the regions a marker's own `reg * ecx` takes are read from that line's events, which
is where a scrape of `reg * esi` came back empty), and, when the frame has elements, compiles once more with
`slot F @K OFFSET-IT-HAS` per element (answered `same`, with the size). The probe compiles' code is the code of the
lines alone (tests/probes/c2force17.py `_names`). Not listed: parameters the packer does not place, constants' `k`
names (a constant's row has its temporary's name), block and scheduling numbers (`numbers`, next). With 512 reg lines
or more (the DLL's limit) only the candidates they name are listed.

### `numbers`: what a line names by number, in a fixed form (2026-12-30)

`layout`, `counts`, `order` / `hold` and the flow kinds name blocks, counters, scheduling regions and sites by number.
One tuple more or fewer before them renumbers what follows, with every name still the same; the line then applies to
another block or region, or to none. `numbers` lists them for the build the other lines give, as `names` does names
(both compilers, x86 code and x64 code):

    uv run tools/c2force.py --c2 17.00-x86 SRC --func F --force numbers: [--directives FILE] -- FLAGS
    uv run tools/prove_layout.py 0xVA [0xVA ..] --numbers        # a `forced` marker's own order and lines

    # numbers _useh: 14 block(s), 10 counter(s), 9 scheduling region(s), 104 flow site(s)
    block 4 3 3 jcc 11                             block N LINE INSTRS END TARGET
    counter _useh - branch L3#1 @5,@6 L4 L3        counter OWNER COPY KIND KEY IDS TAKEN FALLS
    counter _clampsum c2 branch L10#1 @5,@6 L11 L10
    counter _useh - probe:12 L2 @1 - -
    region 0 8 1 8 5,1,3,4,2,7,6,8                 region R NODES FIRST LAST ISSUE-ORDER
    site cse L2#1 1                                site KIND SITE VISITS

`block`: c2's blocks where the layout is decided, numbered as `layout FUNC ORDER` numbers them (the rows of `blocks:`):
the first source line (relative to the function; 0: none), the instruction count, how the block ends (`jcc`, `jmp`,
`falls`, `ends`) and the block its jump goes to (`-`: no jump; `end` / `out`: a jump to no block). With a `layout`
line among the lines the numbers are still those before it reorders.

`counter`: what a `counts` line can set. OWNER is the function whose `counts` line takes the key: the function, or a
helper inlined into it, with COPY `cK` for the helper's K-th inlined copy (the `cK` prefix of a key; `-`: the
function's own). KIND `branch`: KEY is the `L<line>#k` key, IDS the two counter ids (`@T,@F`: taken, not taken), TAKEN
and FALLS the source lines of the two targets. KIND `probe:TYPE` (12: a call; 0: an inlined copy's entry), `switch`,
`call`, `op` (value tables): KEY is the line, IDS the `@ID` or `v@ID`. An inlined copy numbers its counters from 0 and
its lines from another base than the helper's own body, so two copies' rows differ only in COPY. The rows are the
`countslog` rows of the compile: with a `counts` line for the function among the lines, of that build (`countslog *` is
added); without one, of a second compile with `countsmap F` added, and a `# note:` says so: its numbering is the one a
`counts` line's compile has, but inlined copies have counters only under a `counts` line, so none is listed then.

`region`: the scheduling regions as `order FUNC R ..` numbers them, with the number of nodes c2 issued, their lowest
and highest lex, and the lex numbers in the order c2 issued them (after the lines' own `order` / `hold` lines). Two
trees pair their regions by position while NODES and the issue order agree; the first region that differs is where a
tuple was added or removed.

`site`: every flow site (`cse`, `copyprop`, `tailmerge`, `codemotion`, `blockmove`, `headmerge`, `ftail`,
`crossjump`) in the order c2 first met it, SITE as a line of that kind takes it (`L<a>[,L<b>]#k`), and how many times
c2 came to it. These are `flowlog:`'s rows; what c2 chose at each visit is there, not here.

The `# note:` lines about lines that did not apply are the same as in `names`; others say what is missing (`more than
N scheduling regions`, `more than 4096 KIND sites`, `no counters`).

Like `names` it is not a kind of the DLL and needs no newer one: the driver (crates/force17/src/numbers.rs) adds list
lines the DLL has (`blocks F` unless a `layout` line is there, `flowlog F`, `countslog *`) and, for the regions, one
`order F R 65001 < 65002` per region number: the DLL logs every pick of a region an order line names, and a chain of
two lex numbers no region has changes no pick. 512 order / hold lines fit in a compile, so a function with more regions
than that is compiled again per 512 (at most 16 times). The probe compiles' code is the code of the lines alone
(tests/probes/c2force17.py `_numbers`). Not listed: the K of `swap` lines and the tuple position of `recalcload
VAR@POS` (no list line logs them; a DLL change would be needed), and the `#k` of `inline` lines (`inlinelog:` lists
those sites). A region has no source line in the log, so regions pair by position and content only.

### Several files in one process: `compile_many` (x86, 2026-12-22)

One traced compile is mostly start-up (wine, Python, cl, the compiler DLLs). For a search that compiles one source with 50 to
100 sets of lines per step, `cl a.cpp a.cpp ..` does that once for up to 64 files, each with its own directives.
Requested by MSVC-2012-Decomp for hill climbing over `reg` lines.

```python
# tools/prove_layout.py, after load(repo): the project's flags per file; objects as compile_ returns them
res = prove_layout.compile_many(repo, [(path, ["reg F x esi"], keep1), (path, ["reg F x edi"], keep2)], procs=4)
# tools/c2force17.py: any source, one set of flags (C2_BUILD=17.00-x86); the object's path
res = c2force17.compile_many([(src, lines, keep), ...], cl_args, procs=1, batch=64, timeout=None)
```

Both return `[(log, object), ...]` in the caller's order. Each log is what a single compile writes to `keep/c2trace.log`:
its line numbers N in `# c2force N applied ..` are the caller's, from 0. `keep` is one directory per job (two jobs
with one directory are refused); the object, log and `c2force.txt` are written there. A source may appear any number of
times and is compiled in place, not copied (a copy elsewhere changes `?A0x..` names and relative includes).

- **What fails alone.** A file that does not compile, or in which c2 dies, is compiled again by itself; when that fails too its
  entry is `(message, None)`. The files it took with it go into a new process. `timeout` (seconds a process): the file c2 was
  in when it ran out gives `(message, None)`.
- **What is compiled one by one**, by the same call: `// build: ltcg` files, flags such as `/GL`, `/MP`, `/Zi`, `/Yu`, and
  every build except 17.00.61030 x86, for which the proof below was not made. No kind of line is excluded.
- **The compile cache** is neither read nor written for a batch. Files compiled one by one use it as always.

**How cl does it [C].** cl loads c2.dll once, keeps the handle and calls `_InvokeCompilerPassW(argc, argv, ..)` once per
file, in its own process. cl 17.00 first runs c1xx on every file and then c2 on every file, in an order of its own (seen: `b`
before `a` for `cl a.cpp b.cpp`), so counting files would give one file another's lines. The DLL hooks that function
(table key `force.invoke`) and reads the source's name from c2's own `-f` argument.

**The directive file** then has one section per file:

```text
reg  ?f@@YAHH@Z k edi                   # before the first `file` line: for every file, numbered first
file a.cpp                              # the source as c2 gets it (full path), or its last component; "quotes" for blanks
reg  ?f@@YAHH@Z i esi
file "Z:\src\a.cpp" "Z:\out\2\a.obj"   # optional: where the object goes instead of cl's /Fo (the listing beside it, .asm)
reg  ?f@@YAHH@Z i ebx
```

The k-th time c2 gets a name it takes that name's k-th section; copies of one source give c2 the same input, so which copy
is which does not matter. The log is split the same way: `# file S NAME` (S: the section, from 1; 0: none), a single
compile's log up to its `# end seq`, `# file S end rc RC`. In a compile that is not a batch a `file` line is
`unsupported`, which stops the run.

**Nothing of ours is left over [C].** Every variable of c2trace.dll (557, function-local ones too) is in two sections,
`.c2td` and `.c2tb`. They are copied when the DLL has installed its hooks, and copied back whole at each
`_InvokeCompilerPassW` entry: there is no list of things to reset that could miss one. What lives as long as the process is
one struct, `bt`: the log's handle, the lock, c2's address, the copies, the names seen so far, c2's replaced arguments.
`c2trace.py install` reads the DLL's object file and stops when any other variable is outside the two sections
(`check_statics`), and a test adds one to see it reported.

**c2's own leftovers.** After a file whose c2 returned an error or faulted, nothing from that process is used. Otherwise the
evidence is comparison: object bytes, relocations, symbols and logs (heap addresses in order of appearance) against single
compiles, files in random orders.

| compared | runs | different |
|---|---|---|
| tests/data/c2f17, every kind of line, files without lines, bad and refused lines | 612 | 0 |
| MSVC-2012-Decomp functions, 1 to 8 random lines each | 602 (160 functions) | 0 |

The first trials did differ, for a reason that has nothing to do with sharing a process: a batch asked for no listing. With
`/FAsc`, which every traced compile passes, c2 gives some tuples (jumps mostly) other line numbers than without, so
`L<a>` sites and `blocks` rows moved by a line, and `codemotion _tm L2 off` found no site (f.cpp: other code). A batch
passes `/FAsc` too. The same holds for a line written by hand: take `L<a>` from a compile with `/FAsc`.

**Time.** 64 sets of three random `reg` lines on one source of MSVC-2012-Decomp, seconds a file, wine on an M1 with a load of
22 to 40 from other work (so only the ratios carry over):

| | physreg.cpp (49 instructions) | good_candidate.cpp (252) |
|---|---|---|
| one by one, 1 process | 1.98 | 1.40 |
| one by one, 4 processes | 0.69 | 0.43 |
| batches of 4, 1 process | 0.59 | 0.44 |
| batches of 16, 1 process | 0.26 | 0.25 |
| batches of 64, 1 process | 0.15 | 0.19 |
| batches of 4, 4 processes | 0.16 | 0.18 |
| batches of 16, 4 processes | 0.094 | 0.102 |

Tracing costs nothing that shows: the stock compiler took 0.13 to 0.14 s a file for the same 64, `compile_many` 0.13 to 0.16. What
is left is parsing: `/Zs` alone (c1xx, no code) took 0.10 to 0.13 s of it, once per file although the source is the same.

## Profile counts: `counts FUNC KEY ...` on cl 17.00 (2026-12-18)

```
# give f a profile in a compile that has none: 1000 calls, the first branch on line 3 taken 999 times in 1000,
# every other counter filled in from the flow graph; list what c2 kept
counts f entry=1000 fill L3=999/1
countslog f
# replay a real profile: the profiled link's listing gives one counts line per function
uv run python tools/pgolayout_trace.py run g.c out "0 3000"      # /LTCG:PGI, a run, /LTCG:PGO (traced)
uv run python tools/pgolayout_trace.py replay out                # /LTCG with the counts lines, compared per function
```

`counts` makes c2 compile one function as if `/LTCG:PGOptimize` had read a profile for it: the inliner aside (it
runs before c2 reads the function), everything that tests the profile sees one, so block order, dead-trace
separation, loop rotation, `speed`, switch expansion and register allocation's weights all follow the counts given.
It needs no `.pgd` and no profiled link; any `/GL` or plain `/c` compile works. Both 17.00.61030 compilers (x86 code
and x64 code) have it.

Counts measured rather than guessed: `tools/c2count.py` counts the blocks and branches of c2.dll's own functions while
it compiles a corpus, and `c2count.py counts` writes this line for one of them through a byte-exact forced build
(docs/c2/c2count.md).

### Keys

| key | meaning |
|---|---|
| `entry=N` | the function's call count (counter 0). Required: without it the line is refused |
| `total=N` | the database total that c2 scales hot/cold thresholds by (default entry x 1000) |
| `@ID=N` | counter ID set to N (the IDs `countslog` prints) |
| `L<line>[#k]=T/F` | the k-th probed branch on that source line taken T and not taken F times; `-` leaves one side unknown |
| `status@ID=S` | the branch record's status (the instrumented build's branch state; 0 = never seen) |
| `bi@ID.SUB=TYPE:STATUS[:EXTRA]` | a branch record as the database holds it; on a loop test (SUB 0) EXTRA 1 says the instrumented build probed the loop as rotated, which LgZtripTest1 needs to rotate it again; `fill` gives that itself (see "Loops" below) |
| `v@VID=VAL:CNT,...` | a value histogram (switch, indirect call or operator value probe) |
| `vflags@VID=F` | that histogram's record flags |
| `switch@L<line>[#k]=VAL:CNT,...,default:CNT` | the k-th switch on that line: executions per case value (a range `lo..hi` case takes the counts of every value in it). VAL counts from the switch's lowest case, not the source's value: c2 subtracts that before the table, so for cases 5..12 the source's `case 9` is `4:`; where c2 splits a switch, from the lowest case of each part. `countslog`'s `filled: switch` line lists the cases in this numbering. Works with or without `fill`; with `fill` they are weights |
| `cK` before `entry=`, `@ID=`, `status@ID=`, `L` or `bi@` | on an inlined helper's line: that key for the helper's K-th inlined copy only (`c2@5=0`, `c2L10=5/6`; see "Inlined helpers") |
| `fill` | every branch counter no key gave, from the flow graph (below); a loop test also gets the zero-trip counters and record of an instrumented build |

A key is accepted only if the function has the counter; `countslog FUNC` (or `countslog *`) lists every counter with
its branch line, targets, values and flags, every branch record and value table, then what c2 ended with. Each
branch row ends with `cc C lab X`: the branch's condition code in the IL and its target label (a tuple address, the
same compile's `countsjump` names it). At EmitFunction, once the code is encoded, `countslog` also lists the final
code: `countscode FUNC` every instruction's length in emission order (`lX` a label, `pOP` a pragma) and one
`countsjump FUNC iN cc C to X [@ID sub S own OWNER ctx CTX [cK]]` per jump, with the counter of its branch probe where
it still has one (c2 keeps the PROBEINFO on the tuple through layout and encoding; a loop test's guard copy reads
@ID+2: `sub 1`). OWNER is the function whose counter it is: FUNC, or a helper inlined into it, with `cK` its K-th copy
(every copy numbers its counters from 0, so @ID alone does not say).

A compile takes up to 256 `counts` / `countslog` / `countsmap` lines, each of up to 32,767 characters. Of two `counts`
lines for one function the last one counts.

`countsmap FUNC` gives the same rows and final code in a compile that stays unprofiled: the reader reads as a
profiled read (the counter numbering is that of a `counts` line's compile), PogoAnnotateTuples places the counters,
the value probes are expanded, and then the profile is switched off again. So a build that is byte-exact without a
profile stays byte-exact with `countsmap` (and `speed FUNC off`, which the profiled read needs: 88 of 90 of
MSVC-2012-Decomp's forced functions sampled), and `tools/c2count.py counts` reads which original branch each counter
belongs to off it (docs/c2/c2count.md "From counts to a counts line").

c2 checks the counts the way it checks a real profile (PogoFgCheckCountsAux: every block's count equals what enters
and what leaves it). A profile that does not add up is dropped and the line reports `refused ... inconsistent`.
A real instrumented build counts only a spanning set of arcs and c2 derives the rest, so a hand-written line has to
give either both arcs of every branch or none; `fill` does that: it sends the entry count through the flow graph as
whole executions, splitting at each branch by its keyed T/F as weights (1:1 without a key; a loop ends because the
split keeps an exact remainder) and evenly at other multi-way blocks, then writes both counters of every probed branch.
Keys given with `fill` are weights, not counts.

### Switches and their range check

A jump-table switch has two probes of its own, and `fill` writes both (the PROBEINFO offsets below were found by the
MSVC-2012-Decomp session's c2.dll decompilation, 2026-12-18, and checked here against PogoFgGatherSwitchCounts and
PogoFgGatherBranchCounts on both 17.00.61030 compilers):

- the switch (PROBEINFO type 0x14, at the switch tuple +0x28): +0x1c points at the switch's total, +0x30 is the
  default's count; each case (the tuple's case list at +0x3c, x64-code c2 +0x40; next +4, low/high value +0x10/+0x14)
  points at its count from +0x20. The default label is the tuple's +0x38 (x64-code c2 +0x3c).
- c2's range check before the table (a branch PROBEINFO, type 0x13, flag 0x10 at +0x16, counter ID 0): its taken and
  not-taken counts live in the PROBEINFO itself, +0x20 and +0x28, not in the counter array. Writing them to counters
  0 and 1, as an ordinary branch's, overwrites the function's entry count.

Without a histogram `fill` splits a switch evenly over its cases and the default (the remainders carried from case to
case, so a switch met 55 times gives 5 or 6 to each of 10 cases, not the first ones 6); with a `v@` histogram from a
real profile, or a `switch@L` key, by those counts. `countslog` then lists what it wrote:

```
# c2force counts _sw filled: entry 1000
# c2force counts _sw filled: range check L3 10/990
# c2force counts _sw filled: switch L3 total 990 default 0 cases 0:0 1:0 2:0 3:0 4:938 5:52 6:0 7:0 8:0 9:0
```

(from `counts:entry=1000 switch@L3=4:900,5:50,default:10`: the range check takes the default's 10; the 990 that
reach the table are split 900:50 between cases 4 and 5.)

### Loops: the zero-trip test (loop rotation)

c2 rotates a `while` / `for` loop (copies its head test above the loop as a guard and ends the loop in a bottom test;
docs/c2/layout.md §5) in LgZtripTest1. With a profile it rotates a loop only when the profile says the instrumented
build had it rotated. Before 2026-12-19 a `counts ... fill` line did not say so, and no loop of the function was
rotated: `while (n > 0) { t += p[n]; n--; }` kept its `jmp` back to the test, and a zero fill stayed a loop where the
unprofiled and the profiled build have `rep stosd`. The MSVC-2012-Decomp session found this (2026-12-19) on
LgoEvaluateZero, whose three bit-vector fills lost their `rep movsd`, and found the test in LgZtripTest1.

What a real profile holds for a loop test (read from `/LTCG:PGO` links of tools/pgolayout_trace.py runs, checked on
both 17.00.61030 compilers' code):

- An instrumented build never rotates a loop; it probes the head test as if rotated (PogoProbeZeroTripTest), so the
  test's counter ID has four counters, not two: @ID / @ID+1 are taken / not taken on every visit after the first of
  each entry into the loop (the bottom test once rotated), @ID+2 / @ID+3 the same on the first visit (the guard).
  `while (n > 0)` called 400 times, never with n <= 0, gives @ID+2 = 0 (no zero-trip exit), @ID+3 = 400.
  Every branch has the four counter numbers reserved; a branch that is not a loop test leaves the last two unused.
- The test's branch record (SUB 0) has EXTRA 1. There is no SUB 1 record in the database.

How c2 reads that (cl 17.00 x86-code c2 VAs; the x64-code c2's are where its LgZtripTest1 copy, 102a6d9d.., has them):

- LgZtripTest1, profile flag 2 (510256ee..51025733): a SUB 1 record for the head test (PogoLookupBranchInfoFromData)
  allows the rotation; without one, the test's own record (PogoLookupBranchInfo) with EXTRA 0 and a live status
  (PogoBranchStatusIsLive: 0 or 1) refuses it.
- When it rotates, PogoProbeZeroTripTest(func, jcc, copy) sets the original test's PROBEINFO sub to 1 (it becomes the
  guard, reading @ID+2 / @ID+3) and, with no SUB 1 record, adds one (PogoAddBranchStatus) with the test's status.
- PogoLoopRecogDone then calls PogoFgCheckZeroTripTestsAndCalls (50f7c3b0): a guard (sub 1) gets EXTRA 1 on its
  record; a test with EXTRA 1 that was not rotated gets @ID+2 / @ID+3 added into @ID / @ID+1, so its counts are again
  every visit. It drops the profile (PogoProbedTupleMismatch) when a probed branch has no record, or when it has a
  first-visit counter but not the matching later-visit one.

`fill` now does the same: it walks the first flow graph depth first, and a block that a retreating arc enters (a loop
header, the block LgZtripTest1 copies) has its probed test's executions split into those that arrive from outside the
loop (first visits) and the rest; it writes the four counters and sets EXTRA 1 on the test's record. A loop c2 then
rotates reads them as a real profile's; one it does not (a `do`-`while`, inline assembly in the head, a test that does
not leave the loop) has them folded back by c2 as above, so its counts are what `fill` gave before. The status and
`countslog` lines say what was given:

```
# c2force 0 applied _wsum counts: 1 loop test(s) given an instrumented build's zero-trip counts and record (fill)
# c2force counts _wsum filled: loop test L4 @1 first 500/500 later 500/500
```

(entry 1000, the test even: of the 1000 entries 500 leave at once, and of the 1000 later visits 500 leave.) Inlined
helpers' copies are marked the same, also without `fill` on the function's line (their counters are always filled).

Keys for a loop test:

- `L<line>=T/F` on the test: the weights of both the first and the later visits.
- `@ID+2=N @ID+3=N` with `fill`: the first visits' own taken / not-taken weights, i.e. how often the loop is skipped.
  cn.c's `while (n > 0)` (`countslog`: `branch L4#1 @1,@2 ... taken->L5`, the taken arc leaves the loop) with
  `counts wsum entry=1000 fill @3=9 @4=1` gives `loop test L4 @1 first 900/100 later 100/100`: nine entries in ten
  skip the loop.
- `bi@ID.0=0:0:0` (EXTRA 0): the instrumented build did not have the loop rotated; `fill` leaves the test as an
  ordinary branch and c2 keeps the loop as written (with its `jmp` back). `bi@ID.0=0:0:1` is what `fill` gives anyway.
- `bi@ID.1=0:0` (a SUB 1 record): also allows the rotation (LgZtripTest1's first lookup). This was the
  MSVC-2012-Decomp session's workaround before `fill` gave the records; it is not what a real database holds.
  Without `fill`, a hand-written line that has a loop rotated must also give the four counters, or the guard's
  counts are derived (or the line is refused as inconsistent).

The IDs are the `countslog` ones (`branch L4#1 @1,@2`: ID 1). On MSVC-2012-Decomp's evaluatezero.cpp the three
`ZeroFbv` copies' fills are back to `rep movsd`, and `fill` marks 7 loop tests (3 in the function, L20 @21, L25 @29
and L402 @3769, and 4 in inlined copies). The MSVC-2012-Decomp session reported that a SUB 1 record on L20#1 or L402#1 made
c2 drop the profile; on the committed source, with the tracer of 2026-12-19, it does not (each alone, both, and a SUB 1
record on every one of the function's 453 branches, in two lines, all keep the profile on).

### Inlined helpers

c2 inlines before it reads the function, and an inlined copy gets its own profile context from PogoCreateCallSite:
in a real profiled link the copy's counters come from the helper's own database record. In a compile with no
database PogoCreateCallSite finds no call-graph node bit 0x2000 ("the database has this function"), turns the
profile flag off and calls PogoEarlyBailout, so without the points below any function with a `__forceinline` helper lost its
profile ("c2 dropped the profile"). Three more points make the copy look as a profiled one does:

- point 10, PogoCreateCallSite's node test: the bit set on the node (cleared again at point 11 and at the function's
  end) and, for the length of the call, a current PGD record (TLS +0x107e0, x64-code c2 +0x10814), as
  PogoQueryMDSProbes and PogoIsScaledInlinee read it (a `__forceinline` copy is a scaled inlinee: c2 adds scale probes
  and PogoFgScaleRegion scales its counts to the call site's).
- point 11, PogoReadSimpleProbes for the copy's context (skipped: it would read the database): the copy gets a counter
  array (entry = the function's entry count), record words and a branch record per branch, as PogoReadPBI would give
  it; a `counts HELPER ...` line is applied to it.
- point 8 again, on each copy's own flow graph: `fill`, with the copy's context, so its branch, switch and entry
  probes add up (c2's first flow graph is built before Inline, so the function's own `fill` cannot see the copies).

Point 11 also gives the copy's value probes their tables. PogoReadCounts runs PogoReadSimpleProbes, then
PogoValReadValueCounts (a table per value probe, filled from the database), then PogoReadPBI; point 11 makes the first
return -1, so the other two do not run, and PogoExpandValueProbes, next in PogoCreateCallSite, met a value probe with
no table. Before 2026-12-19 that made any `counts` line (with or without `fill`) fail on a function with a
`__forceinline` helper that divides: c2 value-probes every division, even `(a + b) / 2` (OPDIV, before the constant
divisor is turned into a shift), and PogoAnalyzeValueProbe (50f8d8b0, x86-code c2) read the missing table's pair
counts at +0x10: an access violation, reported as C1001 at p2\main.c line 211. A helper with an indirect call
compiled, but c2 dropped the profile as inconsistent. The MSVC-2012-Decomp session found it on NColBestCoverage
(~1,120 instructions, 25 inlined copies; its only division is the `/ 2` in the inlined FirstOverlapping). Now point 11
makes each copy's table as the function's own are made at point 1 (empty: no value seen, so nothing is promoted or
peeled). tests/data/c2f17/cn.c's usediv
and usecall check both shapes on both compilers; NColBestCoverage with `counts:entry=1000 fill` now has 25 inlined
copies filled, 28 loop tests marked and the profile on at the layout.

The status line counts them: `applied useh counts: 2 inlined helper cop(ies) filled: 10 counter(s), 0 switch(es)`.

A helper's own line, `counts HELPER KEY ...` (as a `--line`: the helper is not in the object), gives every inlined
copy its keys. Its line numbers are the copies' (c2 numbers an inlined copy's lines from a different base than the
helper's own body); `countslog HELPER` lists each copy's counters and lines. A line without `entry=` is refused for
the helper's own body, if c2 compiles one, and still applied to the copies (the run's status is then `applied`).

```
uv run python tools/c2force.py --c2 17.00-x86 tests/data/c2f17/cn.c --func useh --force "counts:entry=1000 fill" \
    --line "countslog _clampsum" --line "counts _clampsum L10=1/99" -- /nologo /GS- /O2
```

One copy alone: `cK` in front of a key gives it to the helper's K-th inlined copy in the function (K from 1, in the
order c2 makes the copies: PogoCreateCallSite), over the keys the line gives every copy, wherever it stands on the
line. L keys alone cannot tell copies apart, since all have the same source lines. It matters most for a count of 0:
c2 moves a trace to the cold section only when its count is exactly 0 (PogoOptTraceIsDead), so a helper that runs both
ways at one call and one way at another needs different counts there. The log says which copy is which:

```
counts _clampsum L10=1/99 c2@1=7 c2@2=93
# c2force countscopy _clampsum c2 ctx 35f388 in _useh              (for a helper with a counts or countslog line)
# c2force countsset _clampsum c2 @0=1000 @1=7 @2=93 @5=1 @6=99     (countslog: the copy's counters before `fill`)
# c2force countsjump _useh i31 cc c to 34dac0 @1 sub 0 own _clampsum ctx 35f388 c2
```

A K that no function of the file has a copy for is refused at the end of the compile (`refused _clampsum counts c9: at
most 2 inlined cop(ies) in a function (_useh)`). A K counts in every function with a `counts` line that inlines the
helper that often: the key cannot name one of them. Asked for
and prototyped by the MSVC-2012-Decomp session (2026-12-25) on RdrGetTuples, which has about 1,150 inlined copies. A
function can have up to 8,192 filled (1,024 before that date; the rest were left without counts).

Ordinary inline candidates (not `__forceinline`) reach PogoAllowInline, which asks PogoLocateFunction for the callee's
database record; that delay-loads pgodb110.dll, which a toolchain without the profile tools does not have (C1350, then
C1001). Point 9 answers for it during a counts replay only (the function the line names, and no database loaded):
no record, so the callee is not inlined by the profile, which is what a real profiled link says of a function the
training run never called. With a real database (`countslog` in a /LTCG:PGO link) the point does nothing.

Measured on MSVC-2012-Decomp's committed src/lglobopt/evaluatezero.cpp (LgoEvaluateZero, x86 code, its flags,
`counts:entry=1000 fill`): 3837 counters, the switch filled, 18 inlined helper copies filled (50 counters), 7 loop
tests marked, the profile on at the layout; the function, one 12,874-byte piece unforced, becomes 6,910 bytes hot and
6,018 cold (7,166 / 6,318 with `frame:align=on`; the original's are 5,468 / 7,459), with the unforced compile's three
`rep movsd`. Before the loop tests were marked (2026-12-18): 7,030 / 5,987 (7,342 / 6,346), one `rep movsd`. The MSVC-2012-Decomp prototype (the profile flag patched on at PogoCreateCallSite, entry
counts in the macros' place) gave 5,206 / 8,279 on its macro version here: it lets the switch's remainders always
fall to the first cases, so more of the table's cases are cold.

### Status lines

```
# c2force 0 applied f counts: 29 counters, 5 value(s) set
# c2force 0 applied f counts: fill gave 8 counter(s)
# c2force 0 applied f counts: the profile is on at the layout
# c2force 0 refused f counts: inconsistent (the counts do not add up: c2 dropped the profile)
```

The last line is printed at dop2_FinalFlowOpts; only "the profile is on at the layout" means the counts reached
block ordering.

### Where it hooks, and why setting the profile flag is not enough **[C]**

A profiled function differs from an unprofiled one long before the counts are copied, so the directive starts at the
reader. Hook points (x86-code c2 VA / x64-code c2 VA; tools/c2builds/17.00.61030-*.json `force.counts`):

| point | x86 code | x64 code | what the hook does |
|---|---|---|---|
| ReadFunction, before dop2_GetInitialTuples | 50e549d7 | 10094860 | TLS profile flag 2 and the master flag 2, so the reader builds switches as value probes (PogoSwMakeSwitch) and keeps the probe tuples a profiled read keeps |
| dop2_InitialOptsAndSetup entry | 50e9ba70 | 100961b0 | master 0 for this function, so c2's own PogoDecorateFG (no database) is skipped |
| after its master test | 50e9ba8e | 100961ce | PogoDecorateFG done by hand: AnnotateTuples, the counter and record-word arrays, a branch record per branch (AddBranchStatus), the keys, value tables (AnnotateValueOpFromPool) and their histograms, ExpandValueProbes, RemoveIllegalTuples, the annotated/decorated TLS words, a database header (machine, total) if there is none |
| PogoFgAnnotateFlowGraph entry | 50f7be20 | 1020a210 | `fill`, once, on the first flow graph |
| PogoExpandValueProbes entry | 50f8dae0 | 1021b270 | `countslog` in a real profiled link: the value tables before the expansion consumes them |
| end of a real PogoDecorateFG | 50f75748 | 10203956 | in a real profiled link: the keys over the real counts, and `countslog` |
| dop2_FinalFlowOpts | 50f06df5 | 10048715 | the status line |
| EmitFunction after encode | 50e5518e | 1009386d | master flag, database pointer and the profile flag put back |
| 9: PogoLocateFunction entry | 50f897b0 | 10216f90 | in a counts replay with no database: returns 0 (no record), so pgodb110.dll is not loaded |
| 10: PogoCreateCallSite's node test | 50f751c9 | 102033a9 | an inlined copy: the node's 0x2000 bit and a current PGD record, for this call only |
| 11: PogoReadSimpleProbes entry | 50f78bf0 | 10206f70 | an inlined copy's context: counters, record words, branch records, value tables, a `counts HELPER` line; the read skipped |

Fields (x86-code c2; the x64-code c2's TLS words are mostly 0x38 or 0x3c higher, listed in the json):

- TLS +0x10700: the per-function profile flag, 2 = optimizing, 1 = instrumenting. About 200 functions test it.
- global PogoMasterFlag (5117f978): the link's mode; the reader (RdrGetTuples, RdrQuestionOp, RdrEntry, RdrFunction),
  the whole-program passes, the inliner, NColMdDoFastRA, the epilog generator and PogoCgExamineCallGraph read it.
- the profile context (TLS +0x10788): +0x18 the branch-record hash table (bucket count at +0x34), +0x1c the int64
  counter array, +0x20 the record words (counter number + 1, bit 29 on a call probe's two counters), +0x24 the
  counter count. A branch record (0x18 bytes): +4 counter ID, +8 type, +0xc status, +0x10 sub, +0x14 extra (1: a
  loop test the instrumented build probed as rotated). A branch PROBEINFO: +0 its context, +4 type 0x13, +8 counter
  ID, +0x10 the record's type, +0x14 sub (its counters are ID + 2 * sub; 1 on a rotated loop's guard).
- TLS +0x10708 "annotated": set by PogoDecorateFG only when the function has no loops to find (TLS +0xdce8 == 0);
  otherwise PogoLoopRecogDone (from LgBuildLoopGraph) sets it after the zero-trip tests. Setting it early is the
  classic way to get `inconsistent` on any function with a rotated loop.
- the database header (5117fa18): +0xc machine, +0x48 the total; 5117fa14 holds its flaky-counts bits.
- value tables (PROBEINFO type 0x15, at tuple +0x28 for a switch or operator, at the call's PROBEINFO +0x18):
  +0x10 pair count per slot, +0x14 values, +0x18 counts, +0x1c the slot's total, +0x20 record flags.

The counts reach blocks in PogoFgAnnotateFlowGraph: GatherCounts (branch, call and switch counters onto arcs),
PropagateCounts, PogoAnnotateBranches (taken/not-taken onto the branch's PROBEINFO), ScaleCounts, CheckCountsAux;
BLOCK +0x190 (x64-code c2 +0xd0) and ARC +0x18 hold the 64-bit counts that block ordering, dead-trace separation and
the hot/cold decisions read.

So flag 2 plus counts is not enough; a compile also needs: the master flag from read time (the reader's shapes), the
value tables, a branch record per branch (with the zero-trip extra on each loop test the instrumented build probed as
rotated, and that test's first-visit counters: LgZtripTest1 reads only the records, and refuses to rotate while a
record says the branch is live; "Loops" above), every counter the database would have (including the ones no tuple
holds), nonzero record words, a database header, annotation deferred to loop recognition, and `speed`.

### Replaying a real profile

`tools/pgolayout_trace.py run` links with `countslog *` and keeps the listing; `replay DIR` turns it into one
`counts` line (every counter, every branch record, the value histograms) and one `speed` line per function, links
the same objects with plain `/LTCG` and those lines, and compares each function's code with the `/LTCG:PGO` build
(jump-table and data addresses and padding normalised). Result on 2026-12-18 with the x86-code c2: **29 of 29
functions give the profiled build's code** (5 hand-written, 24 from `gen` seeds 2 to 5); without the lines most of
them differ. `REPLAY_ZTRIP=0` drops the zero-trip extras, to see what loop rotation owes to them.

tests/probes/counts17.py checks both: `counts ... fill` lines on both compilers (applied, the profile on at the layout,
the code changed, the program's output unchanged; a line with no entry count refused), tests/data/c2f17/cn.c's switch
(`fill` and `switch@L` keys, the range check's and the switch's counts as listed), its inlined helper (two copies
filled; a `counts HELPER` line), its ordinary inline candidate (point 9) and its loops (wsum rotated, with no `jmp`
left, and kept as written with `bi@1.0=0:0:0`; zfill's `rep stosd`), one generated program's replay, and that
program's loop tests: the records with EXTRA 1 in its real profile are the ones `fill` marks in a plain compile.
It also checks value probes in inlined copies (cn.c usediv, a division in a `__forceinline` helper, and usecall, an
indirect call in one): applied, the profile on at the layout.

`c2force17.functions` (the code diffs c2force prints and these checks count) and pgolayout_trace's image listing read
jump tables as data: an instruction never starts on a relocation (an object's DIR32 / ADDR32NB, an image's base
relocation), so a table entry is a `dd` row and a byte index table a `db` row, and the decode resumes at the next
branch target. A function's cold pieces (.text$zy sections) are listed after its own bytes. Before 2026-12-19 both
decoded tables as instructions, and the code diffs left the cold pieces out.

### Limits

- The inliner runs before c2 reads the function: profile-driven inlining is not replayed (give `inline` lines). An
  ordinary inline candidate is treated as absent from the profile (point 9); `__forceinline` helpers are inlined and
  profiled (point 11).
- 17.00.50727 (x64 code, the RTM) has no `counts` port; its PogoLocateFunction (102178f0), PogoReadSimpleProbes
  (102078d0) and the PGD record word (TLS +0x10814) are where 17.00.61030's are, for whoever ports the rest.
- Function order across the image belongs to the linker's profile pass and is not replayed; `replay` compares each
  function on its own, and a cold piece placed outside the function only as the jump that reaches it.
- `fill` invents the counts it is not given. Real profiles count call sites and indirect calls too; those counters are
  kept at -1 (unknown) unless keyed.
