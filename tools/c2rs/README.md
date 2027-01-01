# tools/c2rs: the Rust side of the c2 tools

One Cargo workspace, one binary `c2scope` with subcommands, plus the old `rasim` name and a Python extension.

```sh
cargo build --release --manifest-path tools/c2rs/Cargo.toml     # once (and after pulling Rust changes)
```

| crate | builds | what |
|---|---|---|
| `crates/core` (package `c2core`: `core` is Rust's own crate name) | lib | shared: repository root, the build tables `tools/c2builds/*.json` (`--c2` / `C2_BUILD`, c2build.py's aliases), `--func` matching (c2trace.func_match), JSON input |
| `crates/toolchain` | lib | the traced-compile runner behind tools/c2trace.py, msvc.py, ccache.py, fecache.py, image.py and unitcompose.py: build tables and toolchain paths, c2.dll's image and index, hooks, trace configs, compile and front-end caches, compile clients, Wine, composed units. `TraceRequest` -> `Tracer::run` -> `TraceOutput` (run.rs) |
| `crates/rasim` | lib | the register-allocation simulator (docs/c2/tracer.md, regalloc.md), moved here unchanged |
| `crates/symkeys` | lib | the symbol-key model of tools/symkeys.py: allocator replay, edits, OptHashNode weights, pass-2 sort prediction, `keys`, `whatif` (`--batch`), `levers` (`--var`, `--match`, `--site`), `compare` |
| `crates/metrics` | lib | tools/x64metrics.py: how far two listings are apart (`x64::metrics`), Levenshtein distance, difflib `SequenceMatcher(autojunk=False)` opcodes |
| `crates/slots` | lib | tools/c2slots.py's packer replay (Model, what-if edits): `what`, the `## search` loop of c2slots.py search, slotwant.py's model search (`wantsearch`) |
| `crates/sched` | lib | the scheduler replays: c2sched_x64.py's `simulate` / `check` (K8, Atom), schedwant.py's `analyse` (x86 Region with the P6 / P5 / shortcut replay, x64 Region17 with replay17), c2sched.py on a kept log (parse, `--verify`, report) |
| `crates/trace` | lib | reading c2trace.dll's logs as typed records, the register reports made from them: `c2scope trace regs`, `scratch`, `regmap`; c2's IL as types (il.rs) and the IL reports: `il`, `merges`, `loopheads` (docs/c2/tracer.md "Rust: the trace reader and the register reports") |
| `crates/ncolsim` | lib | tools/ncolsim.py's NColor model (cl 17.00 x64): `prio`, `replay`, `sim`, `ilin` over c2ncol exports, with every WALK_FULL rule |
| `crates/ncol` | lib | tools/c2ncol.py: NColor traced (17.00 x64 / x86, 19.29, 19.38): what each build's probes are (`Target`, `Plan` with a `Role` per hook), a log's typed records (`parse::functions` -> `Function`, `Candidate`, `State`; the `--export` file), the report and --absent: `c2scope ncol`. tools/c2ncol.py starts it and gives ncolsim, derive_prio, c2force and realize the hook texts and the reader (`c2scope_py.ncol_call`) |
| `crates/force17` | lib | tools/c2force17.py, prove_layout.py, derive17.py (cl 17.00): directives of every kind in one forced compile (`Compiler::compile`; `many`: up to 64 files per cl process), what c2 answered (`Said`), the lists `names` and `numbers`, the proof of a block order (`prove`), the registers an original asks for (`derive`; `derive::search` over a `Trials`): `c2scope force17`, `prove-layout`, `derive17`. MSVC-2012-Decomp's own modules answer through `prove::host::Host` (`prove_layout.py --host`) |
| `crates/inlinefind` | lib | tools/inlinefind.py: machine code as values, the image index, the search for inlined functions, the project library, the lists: `c2scope inlinefind index`, `lib`, `scan`, `find`, `leads`, `expanded` |
| `crates/neartriage` | lib | tools/neartriage.py and neartriage_cases.py, the whole tool: listing / object / image readers, the verdict, --regions, --by-case, batch, perturb, listing: `c2scope neartriage`; the Python files start it and give other tools its functions through `c2scope neartriage api` |
| `crates/c2scope` | bins `c2scope`, `rasim` | the command line |
| `crates/pyext` (package `c2scope-py`) | cdylib `c2scope_py` | what the Python tools call in their own process (pyo3, abi3; loaded by tools/engine.py). `src/toolchain.rs`: its `Toolchain`, `Image` and unit map |

```sh
tools/c2rs/target/release/c2scope rasim check SNAP              # = tools/c2rs/target/release/rasim check SNAP
tools/c2rs/target/release/c2scope symkeys whatif --from a.json --func F add:frame@r:3   # = symkeys.py whatif ...
tools/c2rs/target/release/c2scope metrics lev A.txt B.txt       # one element per line
```

## How the Python tools use it

`tools/neartriage.py` is only a start of the binary. Everything that compiles (tools/msvc.py, tools/c2trace.py), every tool that reads a trace log, `c2force.py`, `opsites.py`, `icount.py`'s alignment, `x64metrics.py` and `tsweep.py`'s
scores (bdiff, rdiff, regdiff: every tool that ranks a variant) need the engine: without it they stop and say how to build it. The other tools below still have Python code of their own beside
it, which runs when the engine is not built.

- `tools/c2trace.py` (`run_trace`, `run_tool`, `parse_hook`, `force_hooks`, `write_cfg`, .. and the command without a
  subcommand), `msvc.py`, `ccache.py`, `fecache.py`, `image.py` and `unitcompose.py` call `c2scope_py.Toolchain`
  (crates/toolchain); `c2scope c2trace | msvc | ccache | unitcompose ARGS` are the same without Python. In Rust:

  ```rust
  let ws = Workspace::here()?;                      // the checkout, the environment, the build C2_BUILD names
  let notes = Notes::default();                     // lines for the user; notes.print() writes them
  let mut req = TraceRequest::new("t.cpp", &["@Lower@4=s1"], &["/TP"]);
  req.func = FuncFilter::Named("C::f".into());
  let got = Tracer::new(&ws, Runners::default(), &notes)?.run(&req)?;    // got.status, .output, .log, .hooks, .kept
  ```
  A tool replaced in Python by a callback (`c2trace.run_tool = f`) is passed on as `Runners`. tests/toolchain_saved.py
  holds the answers of the Python this replaced; the cache keys are the same.
- `tools/symkeys.py keys (--imm) | sites | events | tmps | whatif | levers | compare` run `c2scope symkeys` with the parsed arguments (a traced source is exported to a temporary file first; stdin and stdout are inherited, so
  `whatif --batch -` stays a persistent process that ends each answer with `## end`). The trace parser runs in the
  binary too: `symkeys.parse()` hands the log and the build's parameters (hook roles, the image's function table,
  the build table's `symkeys_*` keys) to `c2scope symkeys parse CFG.json` (crates/symkeys/src/parse.rs) and reads the
  export records back (tests/trace_saved.py: saved logs of nine builds, whole and per `--func`). 
- `tools/opsites.py` (`symkeys.py sites | levers --asm-vs`, c2force's swap derive): `opsites.analyse()` hands the
  function's export record, its bundle (listing, final / codegen / lowered IL) and the original's rows to
  `c2scope opsites -` (crates/opsites: a value graph over both listings, one typed record per site kind) and reads
  the records, `--site` specs, tally and report back. tests/opsites_saved.py: its answers on saved bundles of
  cl 13.10, 14.00, 15.00 and 17.00 x64.
- `tools/c2force.py`: the analyses that need no compile run in crates/c2force, in the Python process through the
  extension module (`c2scope_py.c2force(cmd, text)`; no process per question) or as `c2scope c2force CMD IN|-`; the
  compiles and the searches around them stay in Python. `review`: the return-value and the register-argument review of a
  forced compile (review.rs). `log`: every `# c2force` line of a trace log in one pass, all eleven tables
  (`force_log` .. `scratch_log`; log.rs), once per log. `frame`: the slot, colour and colour-membership derives from
  a slots snapshot and the original's offsets (frame.rs). `regs`: what the derive reads off a regs report (rows of a
  name, the DLL's ordinals, a prio line's number, the holder of a register, fpreg candidates; regs.rs). `sched`: the
  order derive's chain arithmetic (sched.rs). `flow`: the flow derive's candidates (flow.rs). `text`: directive lines,
  a --target's limits, the inline derive's call census (text.rs). `report`: the report's rows, one per directive
  from its events (report.rs; the reg, spill, fpreg, prio, riscify, dest and swap rows in regs.rs).
  `c2scope_py.c2force_minimize(lines, passes, ok, log, kept)`: the --minimize loop, each trial a call back into Python
  (search.rs). The swap
  derive's lines come with the opsites answer (`swaps`, `swap_counts`). tests/c2force_saved.py: saved questions and
  their answers (docs/c2/c2force.md "What runs in Rust").
- `tools/x64metrics.py` loads `target/release/libc2scope_py.{dylib,so}` (`c2scope_py.dll`) for `metrics`, `lev` and the
  difflib opcodes (tests/test_seqmatch.py).
- `tools/c2slots.py what` runs `c2scope slots what`; c2slots.search() (the `search` command and `--search`) runs
  `c2scope slots search` with the snapshot and the original's offsets in temporary files; slotwant.search() hands
  its replay / score loop to `c2scope slots wantsearch` (JSON on stdin and stdout; the candidate edits are still
  slotwant.model_edits'). docs/c2/slots.md section 7.
- `tools/c2sched_x64.py EXPORT.json` runs `c2scope sched17 check` (exit 3, silently, when the export lacks the decoder /
  Atom classes: then Python computes them from c2.dll); `tools/c2sched.py` runs `c2scope sched log` on the traced
  log (a compile's, or a kept one with the new `--log LOG`), with the build's OpSchedInfo rows in a parameter file;
  schedwant.analyse() writes the region to `c2scope sched want -` (the x64 statement moves are still computed in
  Python: each is a DAG predicted from moved IL). docs/c2/sched.md "The Rust engine", sched17.md section 8.
- `tools/c2il.py`, `c2merges.py`, `c2loops.py` run the traced compiles and pass the log to `c2scope trace il`, `merges`,
  `loopheads`. Tools that read dumps or merge events themselves call `c2il.parse`, `c2il.SPEC` / `DEFAULT`, `c2merges.parse`,
  `BUILDS` and `hooks_for`, thin forms of `il_dumps`, `il_hooks`, `merges_events`, `merges_sites` and `merges_hooks` in the
  extension module. tests/il_saved.py holds saved reports on the logs of twelve builds.
- `tools/c2trace.py` loads the same module for `split` (c2trace._split, the tokenizer); `c2trace.py regs`, `scratch` and
  `regmap` start `c2scope trace`, and c2regs.py, c2scratch.py and regmap.py get their records from its `trace_call`.
  `tools/ncolsim.py prio | replay | sim | ilin` run `c2scope ncolsim` (whatif and the il* commands are Python only).
  tests/trace_saved.py and tests/regs_saved.py hold saved answers of the first, tests/ncolsim_rs_diff.py diffs the second with its Python; docs/c2/tracer.md "Rust: the trace reader and the register reports", docs/c2/ncolor.md section 14.
- `tools/inlinefind.py` starts `c2scope inlinefind`; in Python is only the compile of `lib`'s units. `c2scope inlinefind-dump` prints what
  `crates/inlinefind` computes; tests/inlinefind_saved.py holds saved answers of it and of every command.
- For the tools with Python code beside the engine (slots, scheduler, ncolsim), `C2SCOPE_PY=1` picks it. The
  outputs are the same: `tests/slots_rs_diff.py` and `tests/sched_rs_diff.py` diff the two on every snapshot, export and
  kept trace on disk (`slots_sched_rs_tests` runs their `--smoke` subsets).
- symkeys' text constants (the constructs behind an edit, a temporary's creator) are in `crates/symkeys/src/text.rs`.
  tests/symkeys_saved.py holds the answers of every command.

docs/c2/symkeys.md section 12 has the measured speedups.
