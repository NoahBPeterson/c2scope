# AGENTS.md: using c2scope to match decompiled functions

For coding agents working on a byte-matching decompilation compiled with MSVC 13.00, 13.10, 14.00, 15.00 or 17.00 (x64). Read this
first; read `docs/c2/tracer.md` for every tool's details. Every tool prints its full usage with `--help`.

## Ground rules

- Run everything with `uv run` from this directory. Setup once: `uv sync && uv run python setup.py --vs2005 DIR`;
  for the other compilers also `uv run tools/c2build.py setup --c2 13.10` (or `--c2 15.00`). Setup builds the Rust
  engine too (`c2scope`; Rust from https://rustup.rs is required); after an update that changed it, build it again with
  `uv run cargo build --release --manifest-path tools/c2rs/Cargo.toml`. Nothing else is needed:
  the build tables carry every c2 function the tools hook (setup checks this at its end), so no
  `work/index/<build>/c2.dll.csv` function index is required for any build. It would only add names for functions no
  tool hooks (hooking one of those by name, `il --at` on it, or a caller printed as its name instead of an address).
- Pick the compiler with `--c2 13.10` (3077), `--c2 13.10.3052` or `--c2 15.00` on any tool, or `C2_BUILD=...`.
  The default is 14.00.50727.762. Using the wrong build gives plausible but wrong answers.
- Pass compiler flags literally after `--`: `-- /TP /MT /GS /EHsc /Gy`. In zsh a `$FLAGS` variable arrives as one
  argument and the compile silently uses the wrong flags.
- `--func` takes a decorated name, a substring of one, `Class::method` or `::free_function`.
- Traced compiles can run on a Windows compile server: `c2trace.py` sends them to the clients listed in
  `~/.config/c2trace-remote` (see the comment above `REMOTE_CLIENTS` in tools/c2trace.py) and says so once per run.
  `C2TRACE_REMOTE=0` keeps them local, for example when a brief says local only or the source must not leave the
  machine. Without a configured client everything compiles locally, and a compile a client does not take is compiled
  locally too. Every tool accepts `--allow-local` (a no-op here; kept so commands written for setups that refuse
  local compiles still run).
  `C2_NO_LOCAL=1` is the hard switch: a compile no server takes fails (status 97) and nothing starts under Wine.
- A candidate checked inside a bigger unit (hoisted headers, unit headers, a pragma): pass `--unit SPEC.json` (or
  `--f3pack PACKDIR` for an f3decomp pack) to any tool; SRC is the candidate, the tool traces the composed unit and
  reports candidate line numbers. docs/c2/tracer.md "Composed units".
- A traced compile logs only the compile of the tool's `--func` (symkeys too, with a current c2trace.dll), so
  a large unit traces about as fast as a small one. `C2TRACE_FUNC=PAT` picks another function; `C2TRACE_FUNC=` (empty)
  logs every function (not symkeys: there, leave `--func` out).
- In a directory reached through a symbolic link (a project's `work/c2scope` link), a relative argument with `..` is
  read as the shell reads it, from `$PWD` (`--image ../GAME.exe`, `../../work/orig.s`), with one note on stderr;
  `C2SCOPE_PHYSICAL_PATHS=1` turns that off (tools/logicalcwd.py).
- Compiles are cached by content (source, includes, flags, compiler build). `CCACHE=0` bypasses the cache.
- Another tool, or another c2force trial, on an unchanged source runs c2 alone: the front end's output is kept
  (tools/fecache.py; a unit with 200 headers: about 1 s instead of 9). A changed header is noticed. So run the tools you
  need on one state of the source before editing it. `C2_FECACHE=0` turns it off.
- A tool prints `c2scope: this checkout is N commits behind the published version` on stderr when it is (GitHub is asked
  at most once a day, the note comes at most once an hour): tell your user, with the commands under it. Update between
  runs, not in the middle of one. `uv run tools/updatecheck.py` asks now; `C2SCOPE_NO_UPDATE_CHECK=1` turns it off.
- Changed a tool? `uv run python tests/run_tests.py --changed` runs the tests your edit can reach, `--only NAME` the
  named ones; the full suite (no option; about 5 minutes for 14.00 on a 10-core laptop, half the cores used) before a
  push. One suite runs at a time per machine: a second one waits. `C2_BUILD=...` picks the build, as for the tools.
- The original's disassembly (`orig.s`) is one instruction per line: `VA mnemonic operands`, capstone style.
- Trust order: a byte comparison against the original, then a traced compile, then a model answer, then a doc
  rule marked [I]. Model answers are hypotheses until one compile confirms them.

## Which tool for which symptom

This table is by symptom, not a list of tools. The full list, one line per tool with its doc, is the table in
README.md; which tool works on which compiler is docs/c2/support-matrix.md (cl 13.10 = Visual C++ 2003 / "vc71" is
covered by neartriage, icount, slotwant, c2force and most others). If a symptom is not below, look there before
writing a script of your own: `rwsweep.py` and `tsweep.py` are the variant search (source spellings compiled and
scored), and `rdiff` is the figure that says a build is nearer (Pitfalls).

| Your draft differs from the original by | Start with | Then |
|---|---|---|
| Any near miss, first (you do not know yet which kind of difference it is) | `neartriage.py orig.s my.s` (two listings, or our `.obj` with `--func F`; no compile, milliseconds: the class — calls, tail-merge, saved-set, count, values, frame-size, block-order, motion, issue-order, operand-order, slots, registers, pad — with its evidence and the next command; `--image EXE --va VA --size N` for the original, a /FAsc listing as the draft; `batch DIR` sorts many; a big switch function: `--by-case [--image EXE]`, one row per case, whatever order the cases are placed in) | the row of this table its class names; docs/c2/neartriage.md (Spore c2force rows 110 / 110, synthetic 99.6%) |
| A different instruction count (extra or missing loads, compares, moves, a loop unrolled or not) | `icount.py SRC --func F --asm-vs orig.s` (each extra/missing instruction: its IL tuple, the pass that made, kept or removed it, a verdict class) | the lever printed for its verdict class (docs/c2/icount.md table); `--vs-func G` compares against another function of the same compile; a `structure` extra's `front end:` line names its tuple shape and the mutations that removed it elsewhere (`effectmine mine --want 'fe:SHAPE:-1'`); most `structure` extras are a statement that means something else than the original's (`= 1` where it ORs), so read the original at that line first |
| The draft is much longer or shorter than the original with the same logic (a helper expanded inline on one side, called on the other) | `callset.py orig.s my.asm --func F` (per callee: calls in the original / in the draft; the two sides' names paired through the aligned calls; no compile) | a callee the original calls more often: `c2force.py ... --force inlinelog:` lists our inline sites with source lines, `inline FUNC CALLEE#k no` per site; docs/c2/callset.md |
| A whole block missing, the aligned diff shows only scattered replacement rows (structure or allocator?) | `callform.py orig.s my.s` (call census by dispatch form: any nonzero form delta = a structural lead; every form equal = the gap is the allocator, not a missing block) | a flagged slot-0 delta: virtual-dtor teardown; a `direct` delta naming `??1...`: devirtualisation; then read around the first side's calls that have no counterpart (`docs/c2/callform.md`) |
| Same instruction count, the draft is shorter/longer in bytes; which side spills | `ncolspill.py run.json --asm orig.s --asm my.s` (whole / split / unallocated candidates with the split cascade, plus per-slot load/store side by side) | `ncolsim.py whatif run.json 'prio:V=N'` on the split cascade's candidates; `docs/c2/ncolor.md` 13 |
| Registers only (same instructions) | `c2trace.py regmap` (which variable wants which register) | `rasim want SNAP regmap.txt` for the source edits that fix them |
| The same, and `rasim want` finds no edit you can write; or the draft has a `volatile` read or a `_ReadWriteBarrier()` beside a value kept in a variable | `regback.py SRC --func F --asm-vs orig.s` (the allocator run backwards: per value the exact condition its register needs, which value must be coloured first, and whether the value was no variable at all) | a `FITS` line: remove the variable (and the `volatile` / barrier) and read the memory again at each use, through a small accessor if the front end folds it; docs/c2/regback.md |
| Two values in swapped callee-saved registers | `c2trace.py regs --why A,B` (priority per block) | `rasim need SNAP 'A>B'` or `reg:A=esi` |
| eax/ecx/edx choices (scratch temporaries) | `c2trace.py scratch --why` | `rasim scratch SSNAP drop:N` / `ins:N`; several `want:` at once: the joint edit set is printed first |
| A variable missing from the `regs` table | its "not in the table" line (volatile, address-taken, propagated away, spilled, left without a register) | the phase named there |
| One huge switch: many cases differ, and you need the first places to fix and which cases will follow by themselves | `c2trace.py scratch SRC --func F --cases orig.s [--image EXE] -- FLAGS` (one traced compile; per case in the original's order: what differs, and own / inherited from a named case / unclear; on top the places to fix with the number of cases that hang on each) | the command on its `first:` line; after an edit run it again. docs/c2/tracer.md "scratch --cases" |
| eax/ecx/edx a step off in many later switch cases | `c2trace.py scratch --phase orig.s` (phase per case, first divergence) | its scan: the one inserted/removed pick that re-aligns most cases |
| x87 compares: `fxch`, the other operand loaded first, an inverted branch; a float stored and reloaded where the original keeps it on the stack | `icount.py` (its `flags:` line names a missing `/fp:fast`); `x87round.py SRC --func F --asm-vs ORIG.s` for the store and reload (which value, and why cl rounded it) | `rwsweep --families cmp` (`b > a`, `!(a >= b)` for `a < b`) |
| x87 operand order, commutative operand order | `symkeys.py sites` (each row's `K` is `swap FUNC K`'s number) | with the original: `symkeys.py sites SRC --func F --asm-vs orig.s` (each order right / WRONG / not compared, sums of 3+ terms too; read the NOT COMPARED count), then `symkeys.py levers` with the same arguments (fixes the WRONG ones, keeps the right ones, prints the declaration to move; `--only K,K` for some of them); without: `levers --site L:A>B ... [--keep-rest]` |
| A load reused in a register where the original reloads it (or the reverse), `op [m], y` against load/op/store | `loadcse.py` (each read: reused or reloaded and the rule; each store: RMW formed or why not) | docs/c2/loadcse.md §4 constructs; `rwsweep --families unalias` |
| The original tests a value again where the answer is already known (`test eax, eax` twice), ours drops the test or merges the arms | `rwsweep.py SRC --func F --families mix --asm-vs orig.s` (every mix of a local and the member for the reads of one value) | docs/c2/loadcse.md 10: two reads of one local fold, a local and the member do not |
| Instruction order (loads, stores, cmp placement) | `c2sched.py` (scheduler decisions) | `c2trace.py il --diff` between passes |
| Instruction order inside one scheduling region (a load issued after a store, a reload first) | `schedwant.py SRC --func F --asm-vs orig.s` (the original's order per region, replayed; the DAG changes that give it: `unalias:X`, `alias:X`, `cut:X>Y`, `ns:X+1`) | a region that prints `cut by the 81-tuple limit`: one tuple fewer before the cut (a parenthesised float expression is one, without code) gives another order; `schedwant.py SRC --cuts -- FLAGS` lists every such region of a unit (M&B 0x4f66e0); `unalias` of a copy's loads: copy from the parameters, not an address-taken local (Spore 00598db0); `alias` of a store: a non-literal index or a member's inlined constructor pins earlier stores (sched.md rule 4a) |
| Xbox 360 (6251): operands of a commutative instruction, or two calls, the other way round | `symkeys.py sites SRC --func F --image GAME.pe --va VA --c2 6251` (each order right / WRONG / unread) | `symkeys.py levers` with the same arguments: edits that fix every wrong order and break no right one; `whatif` for one edit's FIX / BREAK list (docs/c2/symkeys.md 14.7) |
| `symkeys sites` says WRONG for an x87 sum or product, and you need the C++ edit (or `levers` finds no clean set) | `sumorder.py SRC --func F --asm-vs orig.s -- FLAGS` (why each sort is wrong, both passes; then source constructs, each traced once, and every combination of up to 3 predicted offline; the predicted ones compiled, the best printed as a patch) | `--why` alone is one compile; the edit says what the original had there (another helper, a named temporary, N more locals): write that, not the generated names; "none found" comes with the table of what was tried; docs/c2/sumorder.md |
| Operand order that `symkeys levers` cannot move (SU or count decides) | `sulever.py SRC --func F --site 'LINE:A>B'` (which weight component decides, what each operand needs, regrouping) | `--spell 'TEXT' --asm-vs orig.s` compiles the catalogue spellings (`(*(unsigned*)&lo & 0xff)`: SU1, same code; Spore 0068c6d0) |
| An aggregate local whose fields sit elsewhere (displacements of one local off, `slots --orig` votes split) | `framefields.py SRC --func F --orig orig.s` (per element: our field offsets against the original's, extent, order-only differences) | a key in front: the original passes `pair<key, value>` (Spore 00e2c840) |
| Reloads after a loop in the wrong order | `rasim check SNAP --predict` (split-piece numbering) | regalloc.md 3.6.9: first-mention order, dead mentions |
| A near miss that no in-function rewrite moves (a load on the wrong side of a branch, one x87 issue order, a register pair that swaps): a callee's body may be missing from the unit, or there where the original had none | `calleevis.py SRC --func F --asm-vs orig.s -- FLAGS` (each direct callee without a body gets a clean stand-in body; one row per callee, all at once, `--pairs`; rdiff / bdiff and how many other functions of the unit change) | a row that gets closer: write that callee's body (its own source, or `calleebody.py`); a row that gets worse: the original had no summary for it; docs/c2/calleevis.md |
| A function that calls others with addresses of its locals | `calleesum.py EXE --caller VA` | `calleesum.py EXE CALLEE_VA --proto '...'` generates the stub body |
| You want to try a shape: compile a small snippet with given flags and read one function's disassembly | `neartriage.py listing SNIPPET.cpp --func F --c2 BUILD -- FLAGS` (compiles it, prints the function as `VA mnemonic operands` with relocation names; `-o my.s`) | two shapes side by side: `neartriage.py a.s b.s --regions`; several spellings of one line: `tsweep.py` |
| Anything, when you have no idea; or you are about to write a script that tries N one-line source variants and tabulates size / closeness | `rwsweep.py` over the function (it writes the variants: mechanical rewrites, each compiled and scored by rdiff / bdiff) | `tsweep.py SRC --func F --asm-vs orig.s` with `{{a<|>b}}` alternatives you write in the source: every combination compiled, one row each with rdiff / bdiff, instruction count and frame size; a draft that is still far: `--metric inplace` (the original's instructions in place, neartriage's figure); more spots than a grid can take: `--search hill` |
| Code inside an EH frame (C++ destructors, try) | `helpersweep.py` (reference bindings in inline helpers) | |
| An alignment pad (`npad`, `lea esp,[esp]`, `mov edi,edi`) before a loop label on one side only | `c2trace.py loopheads SRC --func F --orig orig.s` (per loop head: the loop-head flag's history, AlignmentWins' numbers; per pad difference: OFFSET (the code before the loop differs) or FLAG (the original's label had no flag)) | `--search`: loop spellings (also of an inline helper on that line) compiled and traced; docs/c2/layout.md 6a.1 (every natural loop is flagged; 14.00/15.00 x87 loops lose it to an airlock block) |
| A store the original keeps and ours drops as dead | `realize.py edit SRC --func F keep:VAR[@LINE] --asm-vs orig.s` (names the pass that removed it from the IL, then compiles opt.md 6's constructs) | docs/c2/realize.md 2.11: none is code-neutral; each says which use or scope the original's source had |
| A tail shared in one and duplicated in the other (switch cases, if/else arms) | `c2trace.py merges` (each jump pair: merged, or the first difference: call target, register, size) | il_fg.md §7.5: twins called by two symbols, scratch rotation, which copy survives; whether that one choice is the whole difference: `c2force.py ... --force tailmerge:L<a>,L<b>=on\|off` (or `codemotion`, `--derive flow`) |
| One store of a constant to a local before a branch where ours has one per arm, or slots paired another way around a local whose address every arm passes | declare the local as the first statement inside each arm (`{ float s = 1.0f; f(.., &s); }` per arm): the packer counts each arm's copy, the head merge after it leaves one store | docs/c2/slots.md rule 3; `slotwant.py` (wants for 4-byte elements too; `--emit-c2force` writes them as cjoin / csplit lines). M&B 0x49bea0, 0x49bbb0 |
| A store to a local sits before pointer loads in ours and after them in the original, and the local's address is the next call's argument (schedwant: `unalias:X`) | the original called an inline wrapper that takes the value by value: `inline void f(T v) { real_f(&v); }` called `f(K)`; also a copy + modify + call that was one inline's body | docs/c2/sched.md "How to move an instruction from source": points-at sets count scopes; a `const T&` parameter or a caller block does not do it (M&B 0x49bbb0, 0x47c1d0) |
| Stack offsets differ (`_x$`/`$T`/`tv` slots in other places, same code) | `c2trace.py slots SRC --func F --orig orig.s` (colours, visiting order, every colour refused and why; ours against the original's slots) | `--search` (single edits: uses, visiting position, a conflict) and `c2slots.py what SNAP uses:X=N` to try one; rules: docs/c2/slots.md |
| The original's slots are known and you want the edit that gives them (A should share B's slot, the frame should be N bytes) | `slotwant.py SRC --func F --image EXE --va VA --want with:A,B --depth 3 -- FLAGS` (why each join fails, then scope / share / size levers, each compiled) | name the few wants that matter: wants derived on big functions are noisy; a size lever is a type hypothesis, check it against what the code writes |
| No source yet? Start here: a first draft of a function from the binary (`lift.py` is another tool: the IL diff of a draft you have) | `il2c_lift.py lift EXE VA --size N --c2 BUILD` (C++ that may recompile byte-identical; `--partial` / `--outline` for big ones) | names and types are placeholders; use the draft's shape (one base pointer, which copies, block order) for the real source |
| A lifted draft (or a match of the lifter's) that is all casts and pointer offsets | `readable.py one F.cpp --flags "/O2 .."` (`run RUNDIR` for an lbench run): structs, fields, methods, objects; the object code stays identical, each step is checked | names and types are guesses; every function makes its own structs (docs/c2/lift2il.md) |
| A lifted draft that compiles to almost the original's bytes (registers, copies, instruction order) | `l2c_search.py CORPUS VA` (every semantics-keeping rewrite compiled, the closest kept, `--rounds N`) | a DIFF only the search produced is a lead, not a lift; a MATCH is the original |
| Code of the original's that your draft lacks or has in another form, and it may be a small function the project knows (x86, x64) | `inlinefind.py --image EXE --functions LIST --lib PROJECT.lib --va VA [--draft OBJ --func F]`: the places that hold a known function's code, on which arguments, where the result goes, and whether the draft has it. `lib UNIT.. --out PROJECT.lib -- FLAGS` once before; `scan` for many functions, `leads --image --drafts` orders them by what differs at the place | it says that the code is there, not that the original called it: in byte-exact functions the source calls a project helper at 1 of 3 such places (docs/c2/inlinefind.md 5). Worth a try where draft and original differ inside the range; nowhere else |
| A call inlined in yours and called in the original, or the reverse (cl 13.10) | `c2inline.py SRC --func F --callee C -- FLAGS` (the cost model per site: size, c, d, loop share, block weight, v, the deciding test) | inline.md rule 3: v < 74 inlines; a site the model never reached (no numbers) may be a callee not compiled yet when its caller was, so try the definition order |
| The same for an x64 binary (cl 17.00) | `lift2il64.py check VA --binary EXE` (needs `C2_CL64`); `tidycheck64.py one` for a readable version that still matches | docs/c2/lift2il64.md |
| An Xbox 360 game (PowerPC: `x360img.py info` says build 8153 = XDK 9328, or 6251 = XDK 6274) | `x360img.py pe GAME.xex OUT.pe`, then `x360check.py OUT.pe VA SIZE f.cpp` (`--c2 6251` for build 6251); `C2_BUILD=xbox360` (8153) or `C2_BUILD=6251` for `il`, `regs`, `rasim`, `c2sched.py` (DAG edges, the Xenon issue model), `schedwant.py --image OUT.pe --va VA` (or `--asm-vs ORIG`: the original's order per region from the PowerPC aligner by alliebyte, abstaining regions listed with the reason; or `--want-lex`), `symkeys.py`; `rasim check --predict` (and the float class: `rasim CMD SNAP --class 1`; the vector registers vr0 .. vr127: `--class 5`, run by the 128-bit build `rasim128`); `tools/ppcvmx.py` decodes VMX / VMX128 words as the listing spells them (x360check uses it: capstone misreads some) | docs/c2/port-x360.md, docs/c2/port-x360-6251.md 5.4, 5.5 (no lifter for PowerPC; `scratch`, `slots` not ported) |
| Xbox 360: a register swap or pick that rasim explains, realised in source | `realize_ppc.py --c2 6251 --from-rasim auto SRC --func F --image GAME.pe --va VA --size N -- /O2` (wanted registers read off x360check's word compare, rasim's answers, realize's catalogue compiled with the Xbox cl) or `realize_ppc.py edit SRC --func F EDIT ..` | docs/c2/realize.md "Xbox 360" |
| /GL + /LTCG code | `c2ltcg.py` (links an LTCG probe and gives the other tools its listing: `c2ltcg.py regmap`, `c2ltcg.py tsweep`); to force choices in /LTCG code (custom conventions: registers for parameters, dead parameters dropped), `c2force.py SRC --func F --asm-vs orig.s --ltcg -- FLAGS` (each trial a traced /LTCG link; tools/c2fltcg.py and tools/ltcg.py build the decompiled VS2005 toolchain, a separate repository cloned as `src/`: README.md) | `ltcgstub.py callees EXE VA` (each callee's kill set, read from the original), `ltcgstub.py stubs` (/GL stubs that reproduce them), `ltcgstub.py cmp` (the target linked with the stubs, against the original); tracer.md "LTCG builds" |
| A statement that differs from the original's (icount `structure`; you need to know what the original does at that line) | `lift.py SRC --func F --asm-vs orig.s` (the original's code lifted to c2's IL at Lower's entry and compared with ours through our own code: `line 280 ours st, original rmw.or` = the original ORs). icount prints the same under its runs | docs/c2/lift.md; trust it where the self-check (our own code lifted back) is 80% or more |
| x64 (cl 17.00, VS2012 Update 4/5 x86_amd64): set up the compiler | `c2stage_vs2012.py ROOT` (ROOT: the unpacked VS2012 ISOs) then `c2build.py setup --c2 17.00`; every tool takes `--c2 17.00` | docs/c2/port-1700.md: what is ported; the x64 back end is a different allocator, scheduler and frame packer |
| cl 17.00, x64 or x86 code: force any one choice of c2, including what a profile decided (block order, cold blocks, which successor gets a jcc: `layout:0,2~,1` (x86), which of two jccs on the same flags comes first: `layout:0^,1,2`, size or speed, inlining) | `c2force.py SRC --func F --force KIND:ARGS --c2 17.00` (or `17.00-x86`); `--force blocks:` lists the blocks; `prove_layout.py` reads the order off the original for MSVC-2012-Decomp; needs Visual C++ 2012 only (`uv sync`, no `setup.py --vs2005`) | docs/c2/c2force.md "cl 17.00 (Visual C++ 2012)" |
| cl 17.00 x86: a callee-saved push in the prologue on one side and after an early return (or only on one path) on the other | `c2force.py SRC --func F --c2 17.00-x86 --force shrinkwrap:on` (says whether c2 shrink-wraps F and, if not, why); `--force frame:align=pad` (a padded frame is never shrink-wrapped: the usual cause in a whole-program build) or `--force shrinkwrap:off` / `shrinkwrap:esi=entry` | docs/c2/c2force.md "Shrink-wrapping": on x86 neither the gate nor the placement reads the profile; a profile moves the late push only through the registers it changes |
| x64: which register did each value get, and why | `c2ncol.py SRC --func F [--why] --c2 17.00` (candidates in priority order, the register per region; `--why`: the priority formula per block) | docs/c2/ncolor.md: NColor is not x86's Color; priority = appearances weighted by free registers per block |
| cl 17.00 x86 (`--c2 17.00-x86`): which register did each value get, why, and what edit would change it (`regs`, `rasim` do not apply: this compiler runs NColor, not Color) | `c2ncol.py SRC --func F --why --c2 17.00-x86 -- FLAGS`; `c2ncol.py SRC --export run.json --il --c2 17.00-x86`, then `ncolsim.py why run.json --func F VAR REG` (who held REG, the levers) / `whatif ... +app:V:B:N / prio:V=P` | docs/c2/ncolor.md 15: x86 order eax ecx edx then esi edi, ebx / ebp only when nothing else covers; 97-99% of zlib's choices as traced; `derive17.py` prints a `# why` line per derived `reg` line |
| Base and index of an address the other way round (`[rax+rcx*8]` against `[rcx+rax*8]`, `[edi+eax]` against `[eax+edi]`; Xbox 360 `lwzx r3, r11, r10` against `lwzx r3, r10, r11`) | `addrwhy.py SRC --func F --asm-vs orig.s` (`--c2 17.00`, the x86 builds; Xbox: `--image GAME.pe --va VA --c2 6251`) (per address: scaled = codegen puts it in the index, the registers are NColor's (x64) or RegAssign's / Color's (x86); unscaled and every PowerPC X-form = the folded add's sort K, its keys and hash) | docs/c2/symkeys.md 14: `swap F K` / `reg` / `scratch` lines are oracles (none on Xbox: the `symkeys levers --site` line); a scaled x64 base needs a longer range, an unscaled pair's order follows key mod 1024; on PowerPC `p[i]`'s scaled offset is rA by SU (no key edit flips it) |
| x64: a c2force derive (`reg` / `prio` lines) and no source edit for it | `realize.py edit SRC --func F --from-c2force F.c2force --asm-vs orig.s --c2 17.00` (the file's wants through `--from-ncol`'s answers and constructs) | docs/c2/realize.md "--from-c2force": 2 of 8 Fallout 4 equivalents became stock matches (a variable boxed in a one-member struct) |
| x64: what source change would give variable V register R | `c2ncol.py SRC --export run.json` once, then `ncolsim.py whatif run.json --func F +app:V:B:N / -app:V:B:N / prio:V=P` | docs/c2/ncolor.md 9: about 95-97% of choices as traced; ties go to the lower lifetime index |
| x64: why are instructions in this order | `c2sched_x64.py SRC --func F [--ready] --c2 17.00` (issue cycle, static priority fields, pairing bonus, unit); `--check` replays the K8 model | docs/c2/sched17.md: 98% of regions exact; macro-fusible compares are held until just before their jcc |
| The instructions are right but registers, eax/ecx/edx picks, stack slots or issue order still differ, and the source-edit searches above found nothing | `c2force.py SRC --func F --asm-vs orig.s --write-directives F.c2force --minimize -- FLAGS` (x64: `--c2 17.00 --image EXE --va VA --size N`): retail's choices derived and forced in a patched c2; `bytes: MATCH` / `bdiff 0` means those choices are the only difference | the section "c2force" below: record the function as *equivalent* (source + directive file), never as a match; each directive is a target for rasim / schedwant / realize |
| A derive on a big function (hundreds of instructions) is slow or ends STUCK with the whole-function bdiff dominated by structure | `c2force.py ... --jobs 4` (parallel pair trials and searches; `--cheap` has no effect on x86 since the derive moved to Rust), `--score regions` (basic blocks scored one by one; the report lists the structural regions), `--follow` (slotwant on skipped `cjoin` conflicts, icount per structural region) | the section "Big functions" in docs/c2/c2force.md: what is forced-equal except structure, and which instructions icount says only one side has |
| Is a non-matching draft equivalent to the original, or does it differ (and where)? Rank candidates by whether they are right before how close their bytes are | `judge.py SRC --func F --asm-vs orig.s -- FLAGS` (both codes executed symbolically, block by block: registers, frame slots, instruction selection, independent order and branch sense factored out; stores, calls, branch conditions and the returned value compared). Batches: `judge.py export` here, `judge.py run` anywhere (standard library only) | docs/c2/judge.md: EQUIVALENT is sound up to the instruction model and the symbol pairings it reports as assumed; MISMATCH names the first differing effect, confirm with an emulator; frames whose locals' addresses escape give false MISMATCHes |
| You have the IL you want (a function's IL at Lower's entry) and need C++ that compiles to it | `il2c.py emit SRC --func F -- FLAGS` (the IL written back as C++: one statement per tuple, structured control flow, calls by undecorated name; needs llvm-undname) | docs/c2/il2c.md: what round-trips (70% of the compiled sample byte for byte) and what the tuples do not carry (alias classes, 15.00 unrolling) |
| A model answer (`ref:V:B`, `extend:V:B`, `P:B:+1`, `add:frame@V:n`) you cannot spell in C++ | `realize.py edit SRC --func F EDIT` (each catalogued construct applied at the block's source lines, compiled, checked) | `realize.py --from-rasim auto SRC --func F --asm-vs orig.s` runs regmap, `rasim want` and the rewrites until one matches; catalogue: docs/c2/realize.md |
| A model answer realize has no construct for (`drop:N`, `uses:X=N`, `conf-:A,B`, `pref:V:REG`, `before:A:B`, `sched:A>B`, a key count) | `effectmine.py mine SRC --func F --want EFFECT --asm-vs orig.s` (generic mutations of the function and its unit, each compiled traced, every model's effect recorded in a database) | `effectmine.py table`: per mutation class, how often it produced each effect elsewhere; docs/c2/effectmine.md |

`SNAP` comes from `c2trace.py regs SRC --func F --export snap.json -- FLAGS`; `SSNAP` from `c2trace.py scratch ...
--export s.json`. `rasim` is `tools/c2rs/target/release/rasim`.

## c2force: when the choices are the only difference

`tools/c2force.py` (docs/c2/c2force.md) compiles with a patched c2 that takes c2's register, slot, scratch-pick and
issue-order choices from a directive file and applies each one only where c2's own legality test allows it (a
refused directive keeps c2's pick). If the forced code is the original's, the source is right and only those choices
differ. **A forced build is never a byte-exact match.** Projects that accept it record the function as
*c2force-equivalent*: the source, the directive file, and a check that re-runs the forced compile against the
original. Results so far: Spore (15.00) 15 functions, the x64 game (17.00) 57, Mount & Blade (13.10.3052) 5.

**Caveat: a forced match can hide a missing return value.** A forced pick also fills registers our source leaves
dead. If our function is `void` and a `scratch ... eax` or `reg VAR eax` line leaves a value in eax at the `ret`, the
bytes equal a retail that returns that value while our source drops it (Spore 0x00ebbd70: retail returns `o`; with
`return o` stock cl produces the forced code). c2force checks this on every forced compile: such a row prints
`# REVIEW: retail returns a value in eax; our source returns void` and ends `# verdict: REVIEW (exit 7)`, never
MATCH (exit 0). Do not record a REVIEW row as equivalent: read retail's callers (do they use eax after the call?),
then add the return value to the source, or show the value is a dead temporary. The same holds for edx:eax beside a
32-bit return, and for rax / xmm0 on x64. A `# NOTE:` about eax (stock cl leaves the same value there) does not
change the verdict.

**The same at a call: a forced match can hide a missing register argument.** If our source declares a callee with
fewer register arguments than retail's (a free function where retail calls a method, a `__fastcall` missing its
second parameter), a forced pick can leave a value in ecx / edx (x64 rcx, rdx, r8, r9, xmm0..3) at the call: the
bytes match, retail's callee reads it, ours takes nothing. c2force reads which registers each of our calls passes
from c2's IL and checks the registers it does not: such a row prints `# REVIEW: retail's call may pass a value in
ecx; our source's callee takes nothing there` and ends `# verdict: REVIEW (exit 7)`. Read retail's callee (does it
read the register before writing it?) and declare it so in the source, or show the value is a dead temporary. A
`# NOTE:` (stock cl leaves the same value there, or edx at a call to a `__thiscall` member, which retail reads only if
its callee is a `__fastcall` method) does not change the verdict.

Directives (`C2FORCE` file; `--force KIND:...` on the command line):

    reg     FUNC VAR[#k] REG        # x86 Color / x64 NColor: VAR's register (regs / c2ncol row name; x64: also a
                                    # partial cover where c2's own pick is NColBestCoverage's). VAR alone
                                    # hits every web of that name; #k picks one (the k-th coloured web or piece)
                                    # x86: a constant kept in a register is k<value> (k0, k-1, k1: the zero,
                                    # minus one, one; regs shows `imm0 ... = 0 (const, 4 bytes) k0`)
    scratch FUNC tN[#k] REG [keep]  # x86 RegAssign's eax/ecx/edx pick for temp tN (keep: leave the rotation cursor)
    slot    FUNC VAR OFF            # frame element VAR at OFF, inside the frame c2 already built (x64: OFF pI =
                                    # parameter home I, or a packed local offset); all slot lines of a function are
                                    # one layout, so two live elements can trade slots
    sswap   FUNC A B                # x86: A and B trade slots (the two slot lines, checked as one layout)
    spill   FUNC VAR[#k]            # x86: VAR stays in memory (every use reads its home): Color's own path for a
                                    # value not worth a register; a value the original keeps in a register only part
                                    # of the time is a split, which this does not choose
    unspill FUNC VAR[#k]            # x86: the other way: a web Color spilled or deferred for a benefit <= 0 (regs
                                    # `spill/defer`; a constant's: each use an immediate) gets the least positive
                                    # benefit and is coloured (`unspill FUNC k0`: the zero loaded once, `xor ebx, ebx`)
    prio    FUNC VAR[#k] MODE       # x86 Color's pop order: MODE first | last | before:OTHER | after:OTHER | N. The
                                    # order two webs wanting one register get it in; usually one prio line explains
                                    # two reg lines (kind prio, in the default under its guard, tries `prio V before:C` for `reg V R`, C the
                                    # web that took R). Splits follow from the order (no directive of their own)
    riscify FUNC K REG|none         # cl 13.10: Riscify's K-th GetReg call (the R rows of `c2trace.py scratch`) gives
                                    # the split-off load REG, or no split; refused reserved / busy / byte / reset
    dest    FUNC K 1|2              # cl 13.10.3052 (experimental): which source a commutative two-address instruction
                                    # overwrites (`add ebp, eax` against `add eax, ebp`); `--force dest:list` lists the K.
                                    # Derived (kind `dest`, after inline), with the `prio` line that undoes the copy's
                                    # extra priority; the other kinds are then named on the compile with these lines
    order   FUNC R L1 < L2 [< ..]   # x86 region R: these DAG nodes (lex numbers) issue in this order where the DAG allows
                                    # (x87 nodes too: c2's FP stack order and SchmdBadForFPSch are re-checked)
    hold    FUNC R L1 < L2 [< ..]   # x86: `order` that also holds back: while an earlier node is not ready, a later
                                    # one waits and c2 issues another ready node (a real DAG edge is still refused)
    swap    FUNC K                  # x86: the K-th commutative operand sort (OptLeftWeightTree; add, mul, and, or,
                                    # xor, ==, !=, x87 too) the other way round; a float chain of 3+ is refused `assoc`;
                                    # an add folded into an address: which register is the SIB base. K is printed on
                                    # every row of `symkeys.py sites` / `events` and opsites (`K 311 ...`)
    fpreg   FUNC VAR[#k] st|mem     # x87: keep the float value VAR on the stack (st: popped first, kept if c2's own
                                    # tests pass: 13.10 FPColor's colourability, 14.00 / 15.00 Color's class 1 with
                                    # its 8-slot split counter and call kills) or drop it to memory (mem); a struct
                                    # local's field is VAR+OFF (`t+4`: its regs row is an unnamed local<key>); #k as
                                    # for reg
    corder  FUNC A < B [< ..]       # frame: the colours (slots) of elements A, B in this address order, in the
                                    # positions they hold (when slot lines are refused overlap / noslot as a group;
                                    # x64: local colours only, a frame size change is refused `frame`)
    cwidth  FUNC VAR N              # frame: VAR's colour aligned to N, its size rounded up to N (13.10: a 1-byte
                                    # colour at +3 of its dword where the original has +0; x64: a char's colour)
    csplit  FUNC VAR                # x86: VAR gets a colour (frame slot) of its own instead of the one c2 put it
                                    # in: one more frame element of VAR's size (an element the original keeps apart)
    cjoin   FUNC A B                # x86: A and B share one colour (one element fewer), when c2's own test passes
                                    # (not live at once, size within 2x); refused `conflict` / `size` otherwise
                                    # A frame element in slot / sswap / cjoin / csplit / corder / cwidth lines:
                                    # its listing name (`_it$62639`), or `_it#k`: the k-th element of that stem
                                    # by scope number, which survives a renumbering (x86 13.10 / 14.00 / 15.00)
    pad     FUNC OFF N              # TEST ONLY: an N-byte hole below frame offset OFF, to test a reading of the
                                    # original's frame. Never an equivalent: counted `test-only pad`, exit status 3
    tailmerge  FUNC L<a>,L<b>[#k] on|off   # x86 cross-block placement (after allocation; SITE = the jumps' source lines
    codemotion FUNC L<a>[#k] on|off        # relative to the function, as `c2trace.py merges` prints l<n>): a common
    blockmove  FUNC L<a>[#k] off           # tail of two jumps merged or kept (the 20-byte size rule either way), a
    headmerge  FUNC L<a>[,L<b>][#k] off    # small join copied over a jmp or not (FgCodeMotion), a block not pulled to
    ftail      FUNC L<a>[#k] off           # its jump, a head / fall-through tail merge or a cross jump not made.
    crossjump  FUNC L<a>[#k] off           # `flowlog FUNC` lists every site; `--derive ...,flow` tries the flips
                                           # (nearest the differing code first; --flow-cap N, --flow-time SEC). No
                                           # `on` for headmerge / crossjump / ftail / blockmove: they have no size
                                           # rule, so a site they skipped has code that differs (refused; `c2trace.py
                                           # merges SRC --func F --pairs` says per site which test failed)
    inline  FUNC CALLEE[#k] yes|no  # 13.10, 14.00, 15.00, 17.00 x64: the inliner's choice at one call site, before
                                    # Globopt. no: the call stays a call (always legal, __forceinline too); yes:
                                    # only the cost model is overridden, and a site c2 stops for another reason is
                                    # refused with it (not a candidate, depth, il-path, later: _alloca, frame size;
                                    # 17.00 also budget: the caller's IL past c2's inlining budget).
                                    # #k counts the callee's sites with the same enclosing chain; a site inside
                                    # inlined copies is A#i/B#j/CALLEE#k. `inlinelog FUNC` (--force inlinelog:)
                                    # lists every site as a line names it. Every other kind is named on the compile
                                    # these lines give: the derive does inline first (kind `inline`, default)
    frame   FUNC align on|off|pad   # cl 14.00, 15.00 and 17.00 x86: the 8-byte stack alignment of a function
                                    # with 8-byte data. on: it aligns itself (push ebp / mov ebp, esp /
                                    # and esp, -8) where c2's own tests allow (refused: no frame-pointer
                                    # omission possible); off: it does not (14.00 / 15.00: nor the pad a
                                    # whole-program link gives it, its parameter order kept); pad: its callers
                                    # keep the stack aligned, so it only rounds its own frame to a multiple of 8 (one
                                    # unused 4-byte local, or push ecx ... pop ecx; `applied ... N bytes added`).
                                    # A plain compile never pads: c2 decides pad in the /LTCG link from the callers
                                    # (CgFinalDoubleAlignDecision), so a function whose frame has a slot it never
                                    # uses needs `pad`, not a source edit. Block order differs as well: MSVC-2012-
                                    # Decomp's `prove_layout.py VA --with frame:align=pad` searches the order with it
                                    # (docs/c2/c2force.md "Frame alignment")
                                    # 17.00 x86 also: pad+callee (a callee relies on the alignment: `add esp, 12`
                                    # stays after each call instead of one for several) and pad-callee (none does:
                                    # the frame of a function without 8-byte data is not rounded up). Each pad also
                                    # with +untrained: the unused slot below the locals instead of above them, as in
                                    # a profiled build's function the profile never saw run
    conv    CALLEE dead=K[,K]       # cl 17.00: every call to CALLEE drops argument K (from 0, up to 30), as a whole-program
                                    # link does for one the callee never reads. x86 also: sse (float arguments in xmm0..3),
                                    # align (CALLEE is padded: `push ecx` / `pop ecx` around a nested call to it), params
                                    # (the padded order of stack parameters, in CALLEE and in its callers: 8-byte ones
                                    # last, so an original with every argument 4 bytes higher and a small one in the
                                    # first slot; docs/c2/c2force.md "Calling conventions")
    shrinkwrap FUNC off|on          # cl 17.00 x86: where the prolog saves callee-saved registers. off: all at the
    shrinkwrap FUNC REG entry       # entry (no push delayed past an early return; always legal); REG entry: that
                                    # register at the entry, the others where c2 puts them; on: a check (`same` when
                                    # c2 shrink-wraps, else `refused` with its reason: an aligned frame, EH, /GS ..).
                                    # Not the profile on x86: c2 never shrink-wraps a padded frame, so an original
                                    # with every push in its prologue usually wants `frame FUNC align pad` (which
                                    # also explains a push ecx slot); `off` when the frame is not padded
                                    # (docs/c2/c2force.md "Shrink-wrapping")
    speed   FUNC on|off [ncolor=on|off]  # cl 17.00: the function compiled for speed or for size. ncolor= (x86, with or
                                    # without the on|off) sets it for the register allocator alone, then puts it back: an
                                    # experiment (no build does it) that shows what size costs change in NColor: a load
                                    # folded into up to 3 compares (docs/c2/c2force.md "Speed for NColor alone")
    recalc  FUNC VAR on|off         # cl 17.00 x86 NColor: a constant (or a one-definition value such as d*4) in a
                                    # register or rebuilt at each use: on folds the region (immediate / lea at each
                                    # use), off keeps its register; both size tests (step 6, and step 7 that /O1
                                    # runs for a register lost at calls). VAR may be k<value> (k0, k1357, k0x54d),
                                    # also in reg / spill / unspill / prio lines; `ncollog FUNC` lists every
                                    # region's benefit, cost and answer. Refused: not recalculable, no register
    recalcload FUNC VAR[#k|@POS] on|off  # cl 17.00 x86: one reload of a spilled value rebuilt from its definition
                                    # (NColLoadCanBeRecalcd, a legality test). off: loaded from its home (always
                                    # legal); on: never overrides c2, reports the failed test (`source _d$1 has no
                                    # register at tuple 497`: give d a register, `prio FUNC d first`)
                                    # (docs/c2/c2force.md "Constants and recomputation")

Workflow:

1. Use it last, on a draft whose instruction count and shape already match (icount, aligned diff with registers
   masked). It cannot fix a missing instruction, a different block, a frame size or an instruction choice. One shape
   difference it can force: a call the original makes where ours inlines the callee, or the reverse (`inline`; the
   default derive tries it first, `# inline derive against ...`, and `c2inline.py` says why c2 chose as it did).
2. Derive, minimize and write the file in one run, with the original's listing and the row's own flags:
   `uv run tools/c2force.py --c2 BUILD SRC --func DECORATED --asm-vs orig.s --write-directives F.c2force --minimize
   --keep K -- FLAGS`. x64: `--c2 17.00 --image GAME.exe --va 0xVA --size N` instead of `--asm-vs` (no `--minimize`
   on x64; its files are 1 to 6 lines). Pass the full decorated name for long C++ names.
3. Read the report: every directive `applied` or `same`; `bytes: MATCH` (x64) or `forced bdiff 0` (x86) and the last
   line `# verdict: MATCH (exit 0)` (exit 7, REVIEW: the caveats above; 4 not eligible: the calls or branches differ,
   nothing derived; 5 stuck; `--json FILE` writes the verdict, residual class and counts for a script); on x64
   no `NOT SAVED`, no `UNDONE later ... NColPostspill`, no `HIGH-BYTE CONFLICT`. x64 slot lines are
   `slot FUNC VAR pI` (parameter home I) or `slot FUNC VAR N` (a packed local offset: the listing's `name$` minus the
   argument area); the derive tries them after the registers, on the register-forced compile, and `# frame check:
   the saves moved` is c2's own follow-up, not a problem. Directives that were refused or not
   reached are left out of the file, kept as `# REFUSED: LINE` / `# NOT REACHED: LINE` comments followed by why
   (`#   refused A<B: not-ready ...` and, for an order chain, the dagdiff's `BLOCKS cut:X>Y` edges). A line applied only
   in part (an order chain with a refused pair, a PARTLY fpreg / spill) is left out or cut to the part that applied
   (match or not), each re-verified to give the forced code (`# trimmed ...`), and the kept set is compiled once more
   (`re-verified (one compile)`), so a replay reproduces the forced bytes and a check that requires every line
   applied passes; a line that cannot be trimmed stays with a `# WARNING: kept a directive applied in part`.
   Progress goes to stderr, one line per phase (`c2force: [94.9 s] check 1: ... (7 compile(s), 1 cached)`). Under a
   shell timeout pass `--budget SEC` (about 20 s under the timeout: no kind starts past it, the forced compile and
   the file still come, with `# budget: ... not done: ...` naming what was skipped); `--jobs N` (default 2) compiles
   independent trials at once, `--jobs 1` on a host whose cores are all busy.
4. Not a match yet? The derive is one pass and a forced register can move other values:
   - derive again on top of what worked: `--directives F.c2force --derive scratch,order` (a second round);
   - drop the registers: `--derive scratch,order` (Spore 00957710 went from 30 to 103 differing bytes with them);
   - the report's `# WARNING: the derived <kind> directive(s) made the forced code worse` names lines it left out
     (scored by bdiff / rdiff, aligned measures); a mislocated order chain is the usual one. A chain that puts a
     node before a predecessor it waits on in our DAG (`#     not-ready in our DAG: lex A waits on B, C`) is first
     closed over them (`# order chain(s) closed over the DAG predecessors ...`) and dropped only if that is worse;
   - slot lines each refused `overlap` by the element in the wanted slot: the derive adds that element's partner
     line (the two trade slots, `(pair: ...)`); by hand, `sswap FUNC A B`;
   - the original keeps a value in memory where ours has a register (`mov ecx, [esp+N]` against `mov ecx, edi`):
     the derive searches `spill` lines (kind `spill`, last);
   - an `order` refused `not-ready`: the report prints that region's `schedwant --dagdiff` under the chain (the
     edges that block the original's order, `cut:X>Y`, memory edges first, and whether cutting them gives it);
   - two webs of one name (two scopes, a split): `reg VAR REG` moves them all, `VAR#k` one; the derive writes `#k`
     itself, a hand-written line needs it (M&B 0x4c25e0 `reg a#2 edx`: aligned 21 -> 10). Constants: `k0` is every
     web of the zero (`imm0` every constant); when the zero's webs want different registers, the derive tries
     `k0#k REG` per colouring (`# k0 web search`; M&B 0x5261e0 `reg k0#1 ebx`: aligned 2052 -> 1781). Any other
     value whose votes are mixed (`skip t1211: mixed votes`) gets the same search (`# t1211 web search`; M&B
     0x5284a0 `reg t1211#1 esi`: aligned 52 -> 4 in round 1);
   - `skip tN -> REG: not a Color web: RewriteAsReal or RegSimpleAssign ... (a destination that takes its source's
     register)`: no directive picks that register; the line names the source it inherits from (`it takes its
     register from t1211, a Color web`), whose `reg` line moves the whole chain;
   - the original keeps a constant in a register where ours has the immediate (`mov byte [esi+0x188], bl` against
     `, 0`) and the regs row is `spill/defer`: `unspill FUNC k0` (kind `unspill`, derived); a `reg k0` line reaches
     only the coloured webs and says how many others were spilled. The reverse (ours holds the zero in a register
     the original gives a variable): `spill FUNC k0` reaches coloured constant webs too, but usually what is missing
     is the variable: a member re-read after calls (`cmp [esi+N], 3`) where the original keeps a local copy in that
     register (`int mode = kind;`: a source spelling; then `reg FUNC mode REG`, M&B 0x4b7460);
   - `spill VAR#k` / `unspill VAR#k` count regs rows (pop order); `not reached: k0 has 1 web(s) in the regs report,
     not #2; SpillObvious looked at 2 web(s)`: the extra web was cut before its pop and only plain `spill k0` names it;
   - the original has one frame element more or fewer (frame 4 bytes larger with two elements apart that share in
     ours, or the reverse): `csplit` / `cjoin` (kind `colour`: `# colour membership search`). A `cjoin` refused
     `conflict` or `size` means the original's liveness or sizes differ (a source question: slotwant). A slot skip
     `their bytes overlap at different offsets` is never a cjoin: the original's lower element is smaller (M&B
     0x51a420: `vector4 pt` where the original's is an 8-byte pair; slotwant's model says `size:_pt$=8`);
   - `# pad/alignment difference at +X`: a loop or label pad one side has (npad); no directive changes it;
   - a tail shared on one side and duplicated on the other, a join copied or not, a block pulled up to its jump:
     `--derive ...,flow` (not in the default set) lists the flow sites (`flowlog`) and tries each flip on top of the
     rest, one forced compile each, nearest the differing code first (c2force.md "Flow"); a kept flip that moves
     the scheduling regions renames the given `order` / `hold` chains to its regions (or drops them for the order
     derive to redo), so a second round's chains name the compile they run on;
   - an `order` chain refused `not-ready` whose node waits on a predecessor c2 has not issued: `hold` (same syntax);
     the derive tries it when the chain closed over our DAG is worse, and for every pair refused not-ready whose
     blocking nodes do not wait on the later node (`# hold lines for the refused pairs: ... kept`; `no hold line:
     every blocking node waits on the later node through our DAG` means a real edge: schedwant's `cut:X>Y`);
   - `skip VAR: mixed votes (...)`: the line names which coloured web wants which register (`#1,#2 (eax) wants
     esi`); `reg FUNC VAR#k REG` moves one web, and the derive's web search tries them; one web with mixed votes is a
     split (`c2trace.py regs --why`, `rasim want`);
   - `skip VAR -> ebp: the original uses ebp as its frame pointer`: a frame-kind difference (alloca, an aligned
     stack, __try / setjmp, inline asm, /Oy-), not a register; `reg ... ebp` refused `reserved` or not reached says
     when ebp is our frame pointer;
   - `reg tN` not reached, `temp names are per source and per compile`: the file was derived on another source or
     round; derive again (the line lists the nearest temps that have a web);
   - `difference is outside these choices` / `still N from the original`: the lines under it name what is left
     (frame size, frame kind, instructions on one side, block layout, issue order, register reads, displacements,
     pads), each with the tool from the table below;
   - write directives by hand from `c2sched.py --log K/sched/c2trace.log --all` (region, lex, temps) and
     `c2trace.py scratch`; the derive misses pairs that no chain names (Spore 00bff010 needed `order 0 12 < 13` added).
   - the original was built /GL + /LTCG and its functions have custom conventions: derive with `--ltcg` (c2force.md
     "Deriving under /LTCG"); a plain /c compile has other conventions, its code another shape, and the derive stalls on it.
   Many directive sets on one source (cl 17.00 x86, a search over `reg` lines): `compile_many` in tools/c2force17.py
   and tools/prove_layout.py compiles up to 64 in one cl process, 7 to 13 times faster than one by one, with the same
   results (docs/c2/c2force.md "Several files in one process").
5. Try to remove each directive with a real source edit before recording: `schedwant` levers for `order` (a store
   pinned through a pointer, `{ int* q = (int*)(p + off); *q = v; }`, gave 4 Spore stock matches), `rasim want` /
   `realize --from-rasim auto` for `reg`, `realize --c2 17.00 --from-ncol --want-regs VAR=REG` on x64 (plain
   variable names: `ptr`, not `ptr$1`; found 1 real match in 58). Readable source often removes directives too:
   returning a struct by value instead of filling an out pointer, a named result struct, a literal instead of a
   global load (Spore: 2 of 15 became stock matches when rewritten readably).
6. Replay with `--directives F.c2force` (what a project check runs). The directive names (temps, region and lex
   numbers) belong to this exact source: any edit to the function can make them stale, so derive again after
   editing and keep the file next to the source. Frame element names are the exception: a block local whose stem
   several elements share is written `_it#1`, `_it#2` (the k-th by scope number; slot, sswap, cjoin, csplit, corder,
   cwidth), which declarations added before the function do not break; `--directives OLD --stable-names NEW`
   respells an older file, and a `no frame element _it$N; the function's _it elements: ..` line names the candidates.

What it cannot force, and the tool for the source fix instead (the tools explain the difference; the edit is
yours, and none of them is guaranteed to find one):

| cannot force | use instead |
|---|---|
| an `order` refused `not-ready` (a dependence edge, usually a memory alias the original's source did not have; `hold` covers a node that waits only on a predecessor not issued yet, and reports `it waits on this node through the DAG` otherwise) | `schedwant.py ... --dagdiff` names the edge; `schedwant` levers `unalias:X` / `alias:X` / `cut:X>Y` say which source change removes it. Every M&B not-ready left (0x479980, 0x479e20, 0x4b7460, 0x492530, 0x4832b0) is such an edge |
| an instruction the original holds back while it is the only ready one (c2 never leaves a cycle idle) | `schedwant.py SRC --func F --asm-vs orig.s`: a different dependence, or an earlier instruction count, made the original's ready set differ; if it finds nothing (x87 regions often), compare counts with `icount` |
| an instruction in another basic block decided before allocation: a test range analysis folds, a value hoisted or sunk across a branch, loop strength reduction (two induction pointers or one), jump threading, the early tail duplication, the block order (DFS successor order) | `c2trace.py il --diff` for the pass that moved it; rules in docs/c2/layout.md, il_fg.md sections 1-6. The post-allocation choices are forceable: `tailmerge`, `codemotion`, `blockmove`, `headmerge`, `ftail`, `crossjump` (c2force.md "Flow"; `c2trace.py merges` says why a pair merged or not). A cross jump or head merge c2 did not make is not one of them: no size rule decides it, `merges --pairs` names the shape test that failed (M&B 0x4c25e0: `different destinations`, a store the original's source made before the `if`). FgEarlyTailDup only copies the 1-2 instruction block before the exit (c2force.md "Mount & Blade F18") |
| x87 reversed forms (`fsub` / `fsubr`, `fdiv` / `fdivr`, an inverted compare: c2 never chooses between them); an x87 value kept across a call that kills the stack (`fpreg st` keeps its pieces, never the call's store and reload) | the source's operand order and temporaries (docs/c2/x87.md); a callee that pushes no x87 value (x87.md 12.2; `c2x87.py SRC --func F` lists which calls kill the stack, 14.00 and 15.00 only); x87 issue order, commutative operand order and stack-or-memory are forceable (`order`, `swap`, `fpreg`, the last on 13.10, 14.00 and 15.00) |
| which operand a two-address op overwrites (`x = x op y` is `op x, y` whatever the sort; 13.10.3052 only: `dest` forces it where the result is a temp); a SIB order the derive cannot read: a scaled index (`[p + i*4]`: codegen's), an address of three or more registers' sum, a line whose folded adds and addresses do not pair, an add whose result reaches the address through a copy (M&B 0x4caa40 `swap 844`: give it by hand; an add folded straight into its address is `swap`, derived) | the source's operand order (`a + b` vs `b + a`, `x ^= y` vs `y ^= x`) |
| an add materialised before its first use (`lea esi, [edx+eax]; mov eax, [esi+0x30]`) against folded into it (`mov eax, [esi+edx+0x30]; add esi, edx`, 13.10; opsites says `gone`): the pointer is a single-use temp copied into a local (SubsumePseudos merges it into the index's register, legality tests only), then the scheduler breaks the add's dependence (`order` keeps the use after the add, but the add stays two-address) | the source: read the address once more as an expression (`if ((troops[ids[j]].flags30 & 0x10) != 0)` with the pointer kept for the rest), so the optimiser numbers it as a value of its own that the add defines directly (`lea`). M&B 0x5181c0: 0 / 0 with that one edit; c2force.md "Mount & Blade F17" |
| a store the original keeps and ours drops as dead, or the reverse (c2force never adds or removes an instruction) | `realize.py edit SRC --func F keep:VAR[@LINE] --asm-vs orig.s`: names the pass that removed it (GdfRemoveDeadStores, a copy propagation, or code generation) and compiles opt.md section 6's constructs (an address-taken local before a later call, a destructible local still in scope, a store through a pointer in its own block, volatile, a later use); docs/c2/realize.md 2.11. The reverse (ours keeps one): the same rules, usually an address that escapes in ours and not in the original (callee summaries: `calleesum.py`) |
| an alignment pad (`npad`) one side has before a loop label | `c2trace.py loopheads SRC --func F --orig orig.s` (C2FORCE=directives for the forced build): OFFSET (the original's head lies where the rule does not pad: the code before the loop differs) or FLAG (the original's label had no loop-head flag), with the flag's history; `--search` respells the loop. docs/c2/layout.md 6a, 6a.1. `pad` only tests a frame reading, never a code pad |
| copy-propagated base registers | `c2trace.py il --diff` between passes; often a named local vs a re-read |
| 13.10's Riscify registers | `rasim` / `realize --from-rasim auto` |
| a frame element c2 never made (an extra temp, a dead store's slot) or a different conflict set: `cjoin` refused `conflict` / `size`, a slot that needs bytes no colour has (`noslot`); elements c2 made and only coloured differently are `csplit` / `cjoin`, the order or width of whole colours `corder` / `cwidth`; `pad` only tests whether unnamed bytes explain it, never as an equivalent | `slotwant.py ... --want` (scope, share and size levers) |
| an address-taken struct's fields loaded before a loop in the original and inside it in ours (no regs row, no `spill/defer`: Globregs made no web, because a call or store kills the aliased fields over the loop in ours; M&B 0x40dc50 `_Tmp`) | `c2trace.py il --at @FoldTooCheapDefs@8` (memory operands at Color's entry = no web); find what kills them (calls reaching the struct's address, `calleesum.py`); c2force.md "Mount & Blade F17" |
| a value the original keeps in a register in one stretch and in memory in another (a split, not a spill) | `regs` / `rasim want` for the split points (register pressure, calls in the range) |
| x64: partial register covers; where c2 puts a callee-saved save in the homes (it follows which homes the locals and parameter uses leave free; a slot move that changes the frame's size or saved set is refused `frame`) | `realize --c2 17.00 --from-ncol`; for saves, the locals and parameter uses that decide which homes are free |

Pitfalls: run c2force from the c2scope directory with absolute paths; write directive files from Python or a quoted
heredoc (`$S5`, `?$vector@` lose their `$` in a shell); take flags from the function's row (one x64 row needed
`/fp:fast`); judge a match with the project's own comparator as well (c2force's listing diff stops at 40 lines and
counts padding).

## Workflow for one function

1. Get the instructions right first: block order, instruction choice and frame size. The rules are in
   `docs/c2/frontend_il.md` (spellings that are identical after the front end, so not worth trying),
   `opt.md`, `isel.md`, `layout.md`, `frame.md`.
2. Check the translation unit, not just the function: callees with bodies in the same unit change the caller's
   allocation (`docs/c2/callee.md`), and so do declarations such as `__declspec(noalias)`.
3. Then registers: `regmap` -> `rasim want` -> apply the cheapest edit -> one compile to confirm.
4. Then scratch picks, operand order and instruction order, with the tools above.
   If only those choices are left and no source edit is found, `c2force.py` tells you whether they are the whole
   difference (section above).
5. If the model names an edit nobody can write in C++, run `rwsweep` with all families before concluding the
   original used something unusual. Record what was ruled out; it is the most useful thing for the next agent.

## Rewrites that are known to matter with identical final code

From `docs/c2/frontend.md`, `immcand.md`, `symkeys.md` and `x87.md`; each is an `rwsweep` family where noted.

- A same-unit callee that only reads through a pointer parameter (`calleesum`).
- `delete p; p = 0;` inside or outside `if (p)` (`--families guard`).
- Redundant parentheses on float expressions (`--families paren`).
- `__assume(p != 0)` in an inline accessor (an assertion in a release build): every read through it stays its own load, so
  one field is compared again and again in memory, or a whole pointer chain is walked again (docs/c2/loadcse.md 9).
- A class temporary in a folded `&&`/`||` arm leaves a zeroing store to a hidden flag (frontend_il.md addendum).
- A narrow constant stored through the other signedness stops sharing a constant candidate (`--families const`).
- A dead mention (`(void)y;`) or first-mention order changes record numbers and reload order.
- An unused local *with* an initialiser costs one symbol key; one without costs none.
- A copy made before a variable is next modified (`int k = n;` then the loop counts `k`; an inline helper that
  walks its by-value parameter) is two more references to `n` and one more candidate in the block of the copy
  (`realize.py`, construct `copy`; docs/c2/realize.md).
- A statement written at the head of both arms of an if/else instead of before it counts in the arms (it is
  merged back after allocation; construct `headdup`); the same at the tail (`taildup`), also making an `else`.
- `if ((int)V & 1) S; else S;` around an existing statement S: one more reference to V there and none in the
  code, also for `this` and read-only parameters (merged after allocation; 13.10 keeps the test when it reads
  memory). Construct `eqif`; conditions in docs/c2/realize.md §0 rule 8. It is not what the original had, but it
  gives the original's code (Mount & Blade `CharSheet::init_screen`).

## Pitfalls

- Do not compare against a listing from another compiler build or other flags.
- `rdiff` ranks variants in tsweep, rwsweep, helpersweep, realize and effectmine, with `bdiff` as the tie-break.
  It is bdiff up to register and frame-slot choice and the scheduler's moves: one changed instruction can shift
  the allocator's registers for the rest of the function, which bdiff counts on every line and rdiff does not. A
  match is still bdiff 0.
- `bdiff` counts aligned instructions that differ
  as the bytes encode them: registers, displacements, immediates, operand order and size; relocations, call/jump
  targets and padding are masked, but not a relocated field's addend: a field that reads another offset of its symbol
  than the original's (`[g+0x84]` against `[g+0x88]`) counts 1 (x86, our listing with its `.obj`; `_bparts`'s
  `addends`, neartriage's `values:` line, tracer.md). `regdiff` is the same count over mnemonics and registers only: it cannot see a
  wrong displacement or immediate (an x87 sum in another order scores 0). A shape-only difference (registers
  masked) of 0 means the code is right and only allocation differs.
- Doc rules carry [C] (seen in code, trace or compile) or [I] (inferred). Re-check an [I] rule with a probe
  before building on it.
- Model coverage gaps:
  - On 13.10, x87 goes through a separate pass, FPColor (docs/c2/x87.md section 11). It is modelled:
    `rasim check / need 'A>B'` and `need stack:V`.
  - On 14.00 and 15.00, x87 values are coloured in Color like the integer registers (class 1). Their Color
    decisions are read from the trace, not predicted (`c2force fpreg` forces them: a value popped first or
    spilled). The mapping onto the x87 stack afterwards is modelled
    (docs/c2/x87.md section 12: `rasim check --predict`, `need stack:V`): which calls kill the stack, fxch,
    pops, fldz and airlocks.
  - Split points made between rounds are still read from the trace.
  - Reference costs of split pieces are checked on all four builds; on 13.10 one tied-destination cost rule still
    misses (regalloc.md 3.6.11).
