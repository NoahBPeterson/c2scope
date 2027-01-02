# calleevis: does it matter that a callee has no body in this unit?

    uv run tools/calleevis.py SRC --func F --asm-vs orig.s [--only REGEX] [--pairs] [--keep DIR] -- FLAGS

c2 compiles a function before its callers and keeps a summary of it (callee.md, ipa.md): the memory it writes, the
pointers it keeps, the registers it leaves alone. A callee that is only declared has none, and a call to it kills every
global and every address-taken local. Whether the original's unit held a callee's body therefore decides things in the
caller that no listing difference names: a memory edge of the scheduler (an x87 load issued in the call's cycle or the
next), one more Globregs web (register pressure, the split mode), an airlock that two arcs share or not (a load hoisted
above a branch), a dead store kept.

The probe lists F's direct C++ callees without a body in the unit and gives each a stand-in:
`inline __declspec(noinline)`, no store, no call, a result made of its arguments. It compiles F with each stand-in
alone, all at once and (`--pairs`) every pair, and prints per row rdiff and bdiff against the original and how many
other functions of the unit change.

    ?f@@YAHPAUS@@H@Z: rdiff 8, bdiff 17 against the original; 2 direct C++ callees, 0 with a body in the unit
      rdiff bdiff  others  stand-in body for
          8    17       -  (none: the source as it is)
          0     0       0  S::get(int)  <- BETTER
          0     0       0  all 2 at once  <- BETTER
          8    17       0  S::peek(void) const

Rows are sorted best first. With `--pairs` only the pairs better than both of their members are shown (`-v`: all).
`--json FILE` writes every row. A callee that returns a class by value gets `T r; return r;` (listed as "did not
compile" when the class has no default constructor). On two Mount & Blade rows (13.10.3052) it gave the known answers:
0x5284a0 `Slot::is_ready` alone 52 -> 48 and with `GameKeys::is_down` 0; 0x4556d0 `GameData::is_night` 13 -> 0, two
callees much worse alone.

Reading it:

- A row that gets closer: the original's unit knew that callee. Write its body (the project's own source of it, or
  `calleebody.py` for a body with the original's memory effects). Its real body counts only if everything IT calls has
  a summary too; the stand-in calls nothing, so the row shows the best a body can do.
- A row that gets worse: the original had no summary for that callee. "All at once" can be worse than one group alone
  for that reason (Mount & Blade 0x4556d0: one group of three gave a match, all nine together were further away), so
  read the single rows first, then `--pairs`.
- `others`: the unit's other functions that call the same callee change too; a body that fixes F and breaks three
  byte-exact neighbours is not the original's.
- No row moves: callee visibility is not the difference, for the callees that could be given a stand-in. Those that
  could not are listed with the reason (a class returned by value, a template, a constructor, variable arguments).

What it does not do: bodies with the original's effects (calleebody.py), callees reached through a pointer, and C
callees (no signature in the name). Needs llvm-undname. Checked on 13.10, 14.00 and 15.00 (`calleevis_tests`).

## `--real DIR_OR_FILE`: the project's own bodies

A stand-in shows the best a body can do. `--real` (repeatable; directories are searched for `.cpp`, `.cc`, `.c`,
`.cxx`, `.inl`) does the next step: for each callee whose stand-in row is BETTER (with `--only REGEX`: every callee it
selects), it looks up the callee's definition outside its class (`Class::name(..) {`, same number of parameters),
drops `__declspec(noinline)`, makes it `inline`, and puts it before F. Then it reads the listing: every C++ function
that body calls and the unit lacks is looked up the same way, callees before callers, until nothing is left
(`--real-max N` bodies, default 24). A free function the body calls that the unit does not even declare (C3861) is
pulled in as well.

    rdiff bdiff  others  real bodies (--real), with everything they call that has one
       11    16       0  S::get(int): 1 real body  <- the stand-in's 0 / 0 is NOT reached
                          S::get(int)  [src/s.cpp:4]
                          stays declared: ext(int) (no body in --real's sources)

- `<- the stand-in's result`: the project's own source gives what the stand-in promised. Put those bodies in the unit.
- `NOT reached` with `stays declared` lines: the chain ends in a callee without a summary (no body anywhere, a C
  function, an import, an indirect call). Either that callee needs a body too, or the stand-in's result is out of
  reach (a callee that runs a script or calls through a pointer never has a clean summary).
- `<- WORSE than the source as it is` (every body found, the score above the base's): the original did not see
  this body, or saw a different one; the stand-in's gain has another cause (a register the stand-in's summary frees
  over the call, for one). `NOT reached` says look further down the chain; this says stop.
- What a pulled body needs and the unit does not declare (C2065 / C3861 in that body, also in the callee asked for):
  a file-scope variable of the body's own file becomes `extern ..;`; else the first header that file includes by
  `"..."` (beside it or under an /I directory of the compile) whose text has the name is included
  (`declared for them (from the body's file): #include "game/data/skill_cap.h"`). Not found: a line says what was
  searched.
- `<- NO CHANGE with the real body (every body found)`: the score is the base's; the stand-in's gain has another
  cause. `BETTER, short of the stand-in's a / b (n of its m rdiff gained)`: JSON `gained` [n, m].
- A helper a pulled body calls is taken from a file a body was already pulled from when it has one (file-static
  helpers differ between files).
- JSON, per `real` row: `rdiff`, `bdiff`, `better`, `worse`, `stand_in` [rdiff, bdiff], `bodies` (callee, file,
  line), `ends` (callee, why), `declared`.
- `<- beats the stand-in's a / b`: the real bodies do better than the stand-in (a real body can be inlined, and its
  summary is the true one).
- `stays declared: X (its body does not compile in this unit: C2065 ..)`: a pulled body named something the unit does
  not declare (a global, a member the unit's class lacks); X is left declared and the rest is tried again. Only when
  the callee asked for itself does not compile is the row an error (cl's message).
- Several definitions of one callee: one that is not `inline` is taken first (`first of N definitions`).
- A real body is not `noinline`: c2 may inline it, as it would in the original's unit. If the original calls it,
  that is one more fact about the original (it was noinline, or too big).

With several BETTER callees, a last row tries them all at once. The JSON has the rows under `real`.

## Two functions at one address

The linker folds functions with identical code (ICF), so calls to one address may have been calls to two functions, one with its
body in view and one without. The sign: in one caller a global stays in its register across the call, in its neighbours it is read
again after a call to the same address. Mount & Blade `Party::tick_stats` 0x4b2c00 went from 2 to a match with a second,
`inline`, too-big-to-inline const member of the same body beside the opaque one; giving the one function a body for everybody
broke four matched functions in that file (their measurements). calleevis tests a callee for all its calls in F at once, so a better row
here that makes other functions of the unit worse is a reason to try a twin. It does not test single call sites.
