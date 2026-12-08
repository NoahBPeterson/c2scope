# Xbox 360 (PowerPC): setting up the XDK 9328 compiler

The tracer also runs inside the Xbox 360 cross compiler of XDK 2.0.9328: cl 15.00.8153, the VS2008 compiler with a
PowerPC back end (build `xbox360`).

## Setup

Extract the XDK installer (`7z x XDKSetupXenon9328.exe`; nothing is run), then:

```
uv run python tools/x360img.py stage /path/to/XDK work/xdk-stage            # bin, include, lib of the XDK
uv run python tools/c2build.py setup --c2 xbox360 --from work/xdk-stage
C2_BUILD=xbox360 uv run python tools/c2trace.py regs f.cpp --func F -- /O2   # also: il, c2sched.py, rasim check
```

## What works

- `il`: every pass, with PowerPC opcode and register names.
- `regs` and `rasim check`: the allocator's priorities and colouring order (0 mismatches on 14 zlib functions).
- `c2sched.py`: Xenon's dual-issue list scheduler.
- `symkeys.py`: every symbol key replayed, including the commutative operand sorts.

docs/c2/port-x360.md has what was measured and what is not ported.

## Working on a game

```
uv run python tools/x360img.py info default.xex              # which XDK and compiler build made it (Rich header)
uv run python tools/x360img.py pe default.xex game.pe        # the PE image inside a decrypted XEX (also: stfs, iso)
uv run python tools/x360check.py game.pe 82123450 16 f.cpp   # one function, word by word with relocations
```

A game matches this compiler only if `info` reports build 8153. Left 4 Dead 2 does; Xbox Live Indie Games are .NET.
