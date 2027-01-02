# c2scope: see inside the MSVC back end while it compiles

Tools that look inside Microsoft's C++ back end (`c2.dll`) while it compiles your source, so that matching a
decompiled function becomes prediction instead of guessing. Seven compilers are supported, each as one exact build
of `c2.dll` (setup checks its SHA-256):

| product | also called | `cl.exe` | `c2.dll` | option | used by |
|---|---|---|---|---|---|
| Visual C++ 6.0 SP5/SP6 **with Processor Pack 5** | VC6 + PP | 12.00.8804 | 13.00.9044 | `--c2 9044` | VC6-era targets (Vampire: Bloodlines) |
| Visual Studio .NET 2002 | VC7.0, MSVC 2002 | 13.00.9466 | the same | `--c2 9466` | VC7.0-era targets |
| Visual Studio .NET 2003 | VC7.1, MSVC 2003 | 13.10.3077 / 13.10.3052 | the same | `--c2 13.10` / `--c2 13.10.3052` | Mount & Blade |
| Visual Studio 2005 SP1 | VC8, MSVC 2005 | 14.00.50727.762 | the same | default | Fallout 3 |
| Visual Studio 2008 SP1 | VC9, MSVC 2008 | 15.00.30729.1 | the same | `--c2 15.00` | Spore |
| Visual Studio 2012 Update 4, x86_amd64 (64-bit code) | VC11, MSVC 2012 | 17.00.61030 | the same | `--c2 17.00` | x64 targets |
| Visual Studio 2012 Update 4, the x86 compiler (32-bit code) | VC11, MSVC 2012 | 17.00.61030 | the same release | `--c2 17.00-x86` | `c2force` only: every kind of line, and the block order, cold section and size / speed choices a profile makes (`docs/c2/c2force.md` "cl 17.00") |
| [Xbox 360 XDK 2.0.9328](docs/c2/xbox360.md) (PowerPC code) | the VS2008 compiler with a PowerPC back end | 15.00.8153 | the same | `--c2 xbox360` | Xbox 360 targets (Left 4 Dead 2) |
| [Xbox 360 XDK 6274](docs/c2/xbox360.md) (PowerPC code) | the VS2005 compiler with a PowerPC back end | 14.00.6251 | the same | `--c2 6251` | Xbox 360 titles of 2007 (Rich header build 6251) |
| Visual Studio 2017 15.9, `Hostx86/x64` (64-bit code) | VC15 / v141, MSVC 2017 | 19.16.27054 | the same | `--c2 19.16` | partial port: `neartriage`, `inlinefind`, `c2trace` (`raw`/`il`/`%+`), `icount`, `loadcse`, `c2ltcg`, `calleesum`, `tsweep`, `lift2il64`/`x64check`, `xdata`/`ehinfo64` (`docs/c2/port-1916.md`) |
| Visual Studio 2017 15.9, `Hostx86/x86` (32-bit code) | VC15 / v141, MSVC 2017 | 19.16.27054 | the same | `--c2 19.16-x86` | partial port: `c2trace` (`raw`/`il`), `c2ncol --why`, `c2ltcg regs` (`docs/c2/port-1916-x86.md`) |
| Visual Studio 2019 16.11, `Hostx86/x64` (64-bit code) | VC16 / v142, MSVC 2019 | 19.29.30159 | the same | `--c2 19.29` | partial port: `neartriage`, `inlinefind`, `c2trace` (`raw`/`il`/`%+`), `icount`, `loadcse`, `c2ltcg`, `calleesum`, `tsweep`, `lift2il64`/`x64check`, `xdata`/`ehinfo64` FH4 (`docs/c2/port-1929.md`) |

**Looking for "VC7"?** Both are supported: VC7.1 (Visual Studio .NET 2003) is `--c2 13.10` and VC7.0 (Visual Studio
.NET 2002) is `--c2 9466`. VC7.0's version also starts with 13.00, like the VC6 Processor Pack back end, but it is a
different compiler; plain `--c2 13.00` means 9044. Not supported, because their `c2.dll` is a different build (setup
refuses it):
- **Plain VC6 without the Processor Pack**, except SP5's `c2.dll` 12.00.8966 (`--c2 12.00`, docs/c2/port-1200-8966.md, a
  contributed port with known gaps). 12.00.8168 (the 1998 release) and SP6's 12.00.9782 are other builds.
  The Processor Pack replaces VC6's `c2.dll` with 13.00.9044.
- Other service packs or updates of the products in the table, e.g. VS2005 RTM, VS2008 RTM or VS .NET 2003 SP1
  (13.10.6030).

Which compiler built a binary: its Rich header (when the linker wrote one) lists the build of every object, e.g.
build 9044 for VC6 + Processor Pack 5; otherwise compare its code with test compiles.

They trace c2's own decisions (which values get registers and in what order, which register each temporary gets,
the IL at every pass, the scheduler's choices), model the register allocator well enough to answer "what source
edit gives these variables these registers?" in milliseconds, and search for source rewrites that fix an
allocation without changing any code.

The specs in `docs/c2/` describe what the compiler does (front end, optimiser, instruction selection, register
allocation, scheduler, inliner, block layout, x87, stack frame, IL) with each rule marked confirmed or inferred
and backed by probe compiles. VS2005 is the reference; `docs/c2/port-1300.md` (VC6 + Processor Pack), `port-1300-9466.md` (VS .NET 2002), `port-1310.md` (VS .NET 2003),
`port-1500.md` (VS2008), `port-1700.md` (VS2012 x64), `port-1916.md` (VS2017 x64, partial) and `port-1929.md` (VS2019 x64, partial) cover the others.

No Microsoft code or binaries are included. You need your own copy of each toolchain. Setup patches a private
copy of `c2.dll` in this directory (an entry-point hook that loads the tracer DLL); your toolchain is never
modified.

## Setup (once)

Requirements: Windows, or macOS / Linux with [wine](https://www.winehq.org/) (32-bit support);
[uv](https://docs.astral.sh/uv/), [Rust](https://rustup.rs) (cargo) and `llvm-pdbutil` (part of LLVM: `brew install
llvm`, your distribution's llvm package, or an LLVM release for Windows). On Windows the compilers run directly, with
no wine; rustup's default Windows toolchain needs the Visual Studio C++ build tools (or use
`rustup default stable-x86_64-pc-windows-gnu`). Then, in this directory:

```sh
uv sync
uv run python setup.py --vs2005 /path/to/vs2005
```

`/path/to/vs2005` is the directory that contains `VC/` and `SDK/` (for f3decomp: the toolchain its setup unpacks).
Setup checks every requirement, verifies that `c2.dll` is the exact build, fetches c2's public symbols from the
Microsoft symbol server (or pass `--pdb c2.pdb`), builds the function index, creates a wine prefix (not on Windows), builds the
traced toolchain and rasim, and finishes with a regression test (9 checks). If a step fails it says why and how
to fix it; run the same command again and it continues where it stopped.

For the other compilers, after the setup above: `uv run tools/c2build.py setup --c2 13.10` (or `--c2 15.00`),
then add the same `--c2` option to any tool command. For 17.00, stage an unpacked VS2012 first with
`uv run tools/c2stage_vs2012.py ROOT` (`--x86 ROOT` for `--c2 17.00-x86`; for c2force on 17.00 alone, `uv sync` replaces
the setup above: Visual C++ 2012 is all it needs, docs/c2/c2force.md "cl 17.00"); the x64 back end is a different allocator (NColor), scheduler and frame
packer, and docs/c2/port-1700.md lists which tools run there. For 9044, docs/c2/port-1300.md says where its headers come from
(VC6 SP6's Include/Lib) and which tools run. For 9466, stage VC7.0's `bin/` with `include/` and `lib/` (VC7.1's
work) and VC7.1's link.exe in `extra/`, then `uv run tools/c2build.py setup --c2 9466 --from STAGE`
(docs/c2/port-1300-9466.md section 10; /LTCG needs VC7.0's own linker). `tools/c2build.py` explains where it looks for each toolchain.

Updating: the tools say on stderr when your checkout is behind, by how many commits, and what to run. They ask GitHub at
most once a day (`git ls-remote` / `git fetch` of this public repository; nothing about you or your project is sent) and
never update anything themselves. `uv run tools/updatecheck.py` asks now; `C2SCOPE_NO_UPDATE_CHECK=1` turns it off.

Coding agents: read `AGENTS.md` first (which tool for which symptom, and the rules that avoid wrong answers).

The decompiled VS2005 toolchain that `chk.py`, `ltcg.py`, `c2judge.py` and `c2fltcg.py` build is a separate
repository, [MSVC-2005-Decomp](https://github.com/NoahBPeterson/MSVC-2005-Decomp): clone it as `src/` here
(`git clone https://github.com/NoahBPeterson/MSVC-2005-Decomp src`). The VS2012 c2.dll decompilation,
[MSVC-2012-Decomp](https://github.com/NoahBPeterson/MSVC-2012-Decomp), uses these tools from its own CI.

## Quick start

```sh
# which values became register candidates, their priorities, the order and the registers they got
uv run tools/c2trace.py regs t.cpp --func MyFunc -- /TP /MT /GS /EHsc /Gy
# why A outranks B, block by block; the IL of blocks 10-12
uv run tools/c2trace.py regs t.cpp --func MyFunc --why a,b --blocks 10-12 -- /TP /MT /GS /EHsc /Gy
# the scratch-register picks (eax/ecx/edx rotation) mapped to listing offsets
uv run tools/c2trace.py scratch t.cpp --func MyFunc -- /TP /MT /GS /EHsc /Gy
# the IL at chosen passes
uv run tools/c2trace.py il t.cpp --func MyFunc --at @GrgIdentifyCandidates@4,@Color@4 -- /TP /MT /GS /EHsc /Gy
# which register each of your variables should have, read off the original's code
uv run tools/c2trace.py regmap t.cpp --func MyFunc --asm-vs orig.s --asm-func '?MyFunc@@YAXXZ' -- /TP /MT /GS /EHsc /Gy
# what-if: which single edits make A get a register before B
uv run tools/c2trace.py regs t.cpp --func MyFunc --export snap.json -- /TP /MT /GS /EHsc /Gy
tools/c2rs/target/release/rasim need snap.json --pass 2 'a>b'
# rank source variants ({{x<|>y}} alternatives) by trace numbers and by aligned diff against the original
uv run tools/tsweep.py tmpl.cpp --func MyFunc --metric "regdiff" --show "prio('a',2)" \
    --asm-vs orig.s --asm-func '?MyFunc@@YAXXZ' -- /TP /MT /GS /EHsc /Gy
# in a function with a C++ EH frame: inline-helper rewrites that fix "a before b" without changing code
uv run tools/helpersweep.py tu.cpp --func '?MyFunc@@YAXXZ' --want 'a>b' --asm-vs orig.s -- /TP /MT /GS /EHsc /Gy
```

`orig.s` is the original function's disassembly, one instruction per line: `VA mnemonic operands` (capstone style).
Pass compiler flags literally after `--`; in zsh a `$FLAGS` variable holding several flags arrives as one argument.

## The tools

Which tool works on which compiler build: [docs/c2/support-matrix.md](docs/c2/support-matrix.md).

| tool | what it does | doc |
|---|---|---|
| `tools/msvc.py` | runs cl/link/lib/dumpbin (on Windows directly; elsewhere under this directory's own wine prefix) | |
| `tools/c2trace.py` | patched-c2 tracer: hook any c2 function by PDB name or address, log registers/stack/IL | docs/c2/tracer.md |
| `c2trace.py regs` | register allocation report: candidates, priorities with per-block terms, colouring order, registers | docs/c2/regalloc.md |
| `c2trace.py scratch` | scratch-register picks with the rotation cursor, mapped to listing offsets | docs/c2/regalloc.md §6 |
| `c2trace.py scratch --cases` | one big switch: which cases differ in themselves, which only follow from an earlier one | docs/c2/tracer.md "scratch --cases" |
| `c2trace.py il` | IL dump at any pass | docs/c2/il*.md |
| `c2trace.py regmap` | which register each variable should have, from the original's code (inverse constraints) | tracer.md |
| `tools/c2rs` (`c2scope`) | the Rust engine: `c2scope rasim` (c2's priority formula and colouring order: `check`, `order`, `blocks`, `need`; also as `rasim`), and the fast paths of symkeys, slots, the schedulers, NColor and the trace reader | tools/c2rs/README.md |
| `tools/ncolsteps.py` | cl 17.00 x86: NColor step by step: who holds which register at a tuple, who lost one to whom, the flow graph | docs/c2/c2force.md "NColor step by step" |
| `tools/sumorder.py` | from a commutative sort in the wrong order (`symkeys.py sites`) to the C++ edit that turns it round: why it is wrong, and a search over source constructs predicted without compiling | docs/c2/sumorder.md |
| `tools/calleevis.py` | does it matter that a callee has no body in the unit: each direct callee gets a clean stand-in body, the function is scored against the original with it | docs/c2/calleevis.md |
| `tools/c2ncol.py` | the x64 allocator NColor traced: candidates, priority order, regions, registers (`--export` for the model) | docs/c2/ncolor.md |
| `tools/ncolsim.py` | NColor's model, offline: `replay`/`sim`, `whatif` register edits (prio/bucket/app/split), IL-only inputs. On 60 generated functions made after its last change it gives c2's register for every value (1241 of 1241 on VS2012 x64, 1263 of 1263 on VS2022 x64) | docs/c2/ncolor.md, measured in 12.8 |
| `tools/ncolspill.py` | split/spill report of an export + frame load/store side-by-side for two listings | docs/c2/ncolor.md §13 |
| `tools/regback.py` | the register allocator run backwards: the condition each of the original's registers needs, and which draft variables the original did not have | docs/c2/regback.md |
| `tools/callset.py` | per callee: calls in the original against calls in the draft (which side inlines it), two listings | docs/c2/callset.md |
| `tools/callform.py` | call census by dispatch form, two listings: missing block vs allocator in one command | docs/c2/callform.md |
| `tools/tsweep.py` | try N one-line source variants (`{{a<|>b}}` alternatives in the source) and tabulate closeness (rdiff / bdiff), instruction count and frame size per variant, or any number read from the trace | tracer.md |
| `tools/helpersweep.py` | finds inline-helper rewrites that fix a colouring order without code change | tracer.md, frontend.md |
| `tools/c2inline.py` | why cl 13.10 inlined a call or not, per call site: the callee's size, the cost terms, its loop share, the block weight and the deciding test | docs/c2/inline.md rule 3 |
| `tools/rwsweep.py` | try every mechanical one-line rewrite of a function and tabulate closeness (it writes the variants itself): general search over mechanical source rewrites (identity helpers, aliases, dead uses, swaps): which ones move registers without changing code | tracer.md |
| `tools/c2sched.py` | the instruction scheduler's decisions and a model check | docs/c2/sched.md |
| `tools/schedil.py` | x64 scheduler-input inverse: per region whose issue order differs, an IL order of our tuples that Schedule17's model issues in the original's order (the tuple pairs to flip), else the smallest DAG edit, and whether the original's registers alone give it | docs/c2/sched17.md |
| `tools/x87round.py` | where an x87 value is rounded (stored and reloaded), our code against the original's, and why cl made ours | docs/c2/x87round.md |
| `tools/c2x87.py` | cl 14.00 / 15.00's x87 stack decisions traced: which calls kill the stack, and the callees that push no x87 value (`c2trace.py regs --export` runs it too) | docs/c2/x87.md §12 |
| `tools/ccache.py` | content cache behind every traced compile (`stats`, `clear`; `CCACHE=0` bypasses it) | tracer.md |
| `tools/c2force.py` | forces c2's choices (registers, eax/ecx/edx picks, stack slots, issue order; x64 registers and stack slots) from a directive file, each one checked by c2's own legality test, and derives them from the original: is the source right and only the choices different? A forced build is an *equivalent*, never a match | docs/c2/c2force.md, AGENTS.md |
| `tools/slotwant.py` | frame-colouring inverse: a wanted slot layout (`with:A,B`, `frame=N`, ...) -> source edits (scope, share, array size), each verified by a traced compile | docs/c2/slotwant.md |
| `tools/il2c_lift.py lift` | no source yet? start here: `il2c_lift.py lift BINARY VA --size N --c2 BUILD`. Lift one function of a retail x86 binary to C++ that cl should compile back to its bytes (`--partial` drafts, `--outline` per block) | docs/c2/lift2il.md |
| `tools/roundtrip.py` | your own small C++ functions compiled, linked and lifted back: which shapes come back byte for byte, at /O2, /O1 and /Od |
| `tools/relcheck.py` | do a byte-exact function's relocations point where the original's do? Names that end in an address, float constants, strings and jump tables, which a comparison with relocations masked cannot see | docs/c2/lift2il.md |
| `tools/readable.py` | the lifted C++ as a person would write it: structs with fields, methods, objects and few casts instead of `*(int*)((char*)(t) + 76)`; each step is compiled and kept only if the object code is identical | docs/c2/lift2il.md |
| `tools/l2c_search.py` | a lifted function that compiles close but not exact: compiles every semantics-keeping rewrite (statement swaps, operand order, declarations, signedness, symbol-key aliases) and keeps the closest | docs/c2/lift2il.md |
| `tools/liftforms.py` | does the x86 lifter know every x86 / x87 / MMX / SSE / SSE2 instruction form? One tiny function per form, lifted and run beside the original instructions; `list` checks c2.dll's own instruction table | docs/c2/lift2il.md |
| `tools/liftcalls.py` | does the lifter read every way cl passes values between functions? 897 small callers with their callees, both lifted and run as one program | docs/c2/lift2il.md |
| `tools/liftx87.py` | does the lifter follow x87 values across jumps and calls? 321 small functions, lifted and run beside the original | docs/c2/lift2il.md |
| `tools/liftrun.py` | does the lifted C++ do the same as the original? Each function is lifted, compiled, and its new machine code run beside the original from the same made-up states; one verdict a function | docs/c2/lift2il.md |
| `tools/clbatch.py` | many source files in one cl process, with the objects of single compiles: 3 to 5 times as many compiles a second (`check FILES -- FLAGS` proves it for your files) | docs/c2/lift2il.md |
| `tools/lift2il64.py` | the same for x64 (MSVC 2012 / cl 17.00): `il`, `unit`, `check` (compile with `C2_CL64` and compare), `bench`; `tidy64.py` / `tidycheck64.py` make the result readable | docs/c2/lift2il64.md |
| `tools/roundtrip.py` | a known source against a lift of its own binary through the optimiser: per pass up to the end of GlobalOptimize, which anchors (calls, returns, stores, branch compares) converge and which pass made each one that differs; the final listings compared | |
| `tools/x64check.py` | compile one C++ function with an x64 cl and compare it with the executable, byte by byte and relocation by relocation | docs/c2/lift2il64.md |
| `tools/x360img.py` | Xbox 360 game files to PE images (STFS packages, disc images, XEX2) and which XDK / compiler build made a game | docs/c2/port-x360.md |
| `tools/x360/portmatch.py` | find a c2.dll build's functions, probe sites and globals from another build of the same back end (no PDB): call-graph walk, instruction alignment, probe check | docs/c2/port-x360-6251.md |
| `tools/x360check.py` | compile one function with the Xbox 360 cl (`--c2 6251`: the XDK 6274 one) and compare it with a game image, word by word and relocation by relocation | docs/c2/port-x360.md, port-x360-6251.md |

Worked example: `docs/c2/frontend.md`, "Applied to 0x008e7d40", is the full story of a Fallout 3 function that
went from 98 differing instructions to byte-exact, and `helpersweep` finds that match automatically in 11 compiles.

## The Rust engine (`c2scope`)

The models that searches run thousands of times are also written in Rust, in one Cargo workspace (`tools/c2rs`) that
builds one program, `c2scope`, with a subcommand per model: `rasim` (register allocation), `symkeys` (symbol keys and
the commutative operand sorts: `keys`, `whatif`, `levers`, `compare`), `slots` and `slotwant` (the stack-frame tools),
`sched` and `sched17` (the schedulers), `ncolsim` (the x64 allocator NColor), `trace` (reading the tracer's logs) and `metrics`
(the edit distances x64 comparisons use). Setup builds it; to rebuild after an update:

```sh
cargo build --release --manifest-path tools/c2rs/Cargo.toml
```

You rarely call it directly: `symkeys.py`, `c2slots.py`, `slotwant.py`, `c2sched.py`, `c2sched_x64.py`, `schedwant.py`,
`ncolsim.py`, `c2trace.py` and `x64metrics.py` run it. `c2slots.py`, `slotwant.py`, `c2force.py`, `opsites.py` and the scores of `tsweep.py` need it
(they stop and say how to build it), and so does everything that compiles, traced or not (`msvc.py`, `c2trace.py`, the
compile caches); the others still have slower Python code that gives the same output without it. What it changes is speed, mostly in searches: `symkeys whatif --batch` 25-34x faster,
`levers` 15-65x (a 58-minute search takes 53 s), `schedwant --depth 2` up to 37x, reading a large trace about 4x.
tools/c2rs/README.md lists what each crate covers.

## Lift a function from a binary

`lift2il` turns a function's machine code back into C++ that should recompile to the same bytes. It reads 32-bit
PEs built by MSVC 7.1, 8 or 9 (c2 13.10, 14.00, 15.00):

```
uv run python tools/il2c_lift.py lift game.exe 4d5940 --size 54 --c2 13.10.3052 > FUN_004d5940.cpp
uv run python tools/il2c_lift.py lift game.exe 448eb0 --size 11648 --c2 13.10.3052 --partial   # draft of a big one
uv run python tools/il2c_lift.py lift game.exe 531800 --size 3277 --c2 13.10.3052 --outline    # its shape per block
```

The output is a draft for matching, not readable source: names are addresses (`FUN_<va>`, `g_<va>`) and types are
what the instructions show. On fixed samples of 300-400 functions per game, 30% of Fallout 3's, 22% of Mount &
Blade's and 23% of Spore's recompile byte-identical, mostly functions under 256 bytes (the largest: 5,237 bytes).
Many more compile but differ in register allocation, scheduling or frame layout, which the tools above explain.

For a near miss, `l2c_search.py` tries rewrites that keep the meaning (statement and operand order, declarations,
reference aliases) and keeps the closest. It needs a corpus file for the binary (`corpus.py`; format in its
docstring). Details and limits: docs/c2/lift2il.md.

**x64:** `lift2il64.py` does the same for Visual Studio 2012 (cl 17.00) code, and compiles and compares in one step:

```
export C2_CL64="wine /path/to/VC/bin/x86_amd64/cl.exe"      # Windows: C2_CL64=C:/path/to/VC/bin/x86_amd64/cl.exe
uv run python tools/lift2il64.py check 1401234560 --binary game.exe --flags /O2,/GS-
```

On 1,000 functions of a retail x64 game, 51% recompile byte-identical (82% of those up to 32 bytes, 14% of those of
129-256 bytes). Details: docs/c2/lift2il64.md.

## License

MIT (see LICENSE). The documentation describes the behaviour of Microsoft's compiler as observed through the
tools; names and addresses of c2 functions come from Microsoft's public symbols.
