# Splitting a lifter miss: the original's IL against ours (liftil.py), and injecting IL into c2

A lifted function that compiles to other bytes went wrong in one of two places: lift2il misread the code, or the C++
written from its IL did not give c2 that IL. `tools/liftil.py` tells them apart as far as it can be done.

```
liftil.py one CORPUS VA [--run RUNDIR] [--src FILE]     one function: the differences, the first one first
liftil.py batch CORPUS --run RUNDIR [--n 200]           the split over a lift run (about 2 s a function, --jobs 2)
liftil.py noopt CORPUS [VA..] --run RUNDIR                the same C++ through a c2 whose optimizer is off
```

It needs no hook of its own (the tracer's, at Lower's entry) and compiles once per function. Three ILs, made comparable
(names by reaching definitions, expression trees, both flow graphs walked from the entry, so block order and tail
merges do not count):

- **want**: lift2il's reading of the original;
- **ours**: c2's own IL at Lower's entry for the lifted C++;
- **back**: lift2il's reading of our compiled bytes.

| verdict | means |
|---|---|
| same | want = back: our code computes what the original computes. What differs is copies and temporaries, registers, scheduling, block order, the frame |
| lower | want = ours, want != back: the IL was right at Lower; what c2 did after it differs |
| il | both differ, with one difference at the same place of the original: the C++ did not give that IL |
| mixed | both differ, at different places: undecided |

How far to trust it, on the 37 Spore benchmark lifts that match and can be compared: want = back on 37 of 37 (100%);
want = ours on 30 of 37 (81%), the other 7 being this tool's translation between the two dialects. So `same` is sound,
and `il` is asked for only where both comparisons differ. It does not see: the order of stores and loads; a misreading
both sides share; the offset of a structure field in our dump (the tracer prints only the symbol's name).

## The split (Spore, 1,000 DIFF rows of `sb_box0_spore_o3`, seed 1; 997 of them still differ in this harness)

| verdict | rows of 997 |
|---|---|
| il: an emitter or front-end question | 636 (63.8%), and 75 (7.5%) whose own code does not lift back |
| same: a question of copies, registers, schedule, layout | 197 (19.8%): by byte class structure 96, schedule 52, copies 39, regalloc 8, frame 2 |
| mixed | 58 (5.8%) |
| lower | 31 (3.1%) |

Size decides it: under 256 bytes 150 of 414 (36%) are `same`; from 256 bytes up 47 of 583 (8%). (A first draw of 200 from
`sb_sp3_sw_spore_o3`: il 120, same 56, mixed 16, lower 5, not lifted back 3.) Of the 636: 85 (13%) have exactly one
difference, 189 (30%) three or fewer. By the first difference seen in both readings: a store of another value 102, a
condition 88, a value merging at a join 81, a local's store that is gone 78, how often a value is loaded 77, a copy 72, a
call's arguments 39, the return value 29, a lost store to memory 28, an extra store 25, control flow 17.
Single-difference rows worth opening first:

| what | rows |
|---|---|
| a bool or byte argument: ours widens it (movzx), the original passes the register | 0065cae0, 00edde30, 00e13b50 |
| `base + ((q - p) >> n) * size`: c2 folds the lift's shift and multiply to an `and` (the `vsize` variant is for this) | 00653c40, 008d4400, 0103c800 |
| constructors: an overwritten vtable or member store that c2 drops as dead from our C++ | 00661020, 009671c0, 00ad5ec0, 00d4fcf0, 00ec90c0 |
| `return f();` of an int callee in a bool function: ours adds `!= 0` (the callee returns bool) | 00e0a870 |
| a load c2 merges with an earlier one in ours | 00632ce0, 008db310, 00a77cc0 |
| a frame object the lift split into separate locals: its other stores die | 005961e0, 00ce0ed0, 00b6a9d0 |

## Found by it

- **Alignment filler counted as a write** (lift2il, fixed): `mov edi, edi` before a loop head gave edi a new variable that
  nothing sets, so the loop read an uninitialised bound (Spore 00743bb0). 374 of the 5,000 benchmark rows (7.5%)
  contain one. `Lifter.is_filler`: 6 more of the 5,000 match.
- **A frame structure copied out by dwords** (framecopy.py, a variant): `Vector3 v(..); p->pos = v;` is float stores into
  the frame and integer moves out. The lift's two spellings are a bit cast per dword (1,025 of 5,000 rows have one) and a
  conversion (147 rows kept it because it was closer; it is wrong code: `(int)3.4e38f`).
- **Misreadings in functions whose source we have** (the real source's IL against lift2il's, 78 matched rows, 15 without a
  difference, most of the rest dialect): a call nested in another call's arguments gets the outer call's pushes when
  the cleanup is shared (00999bc0, 00c919e0: `add esp, 0x10` pops four, two were pushed last); a float argument
  stored into a `push ecx` slot is lost when the first call's cleanup leaves the slot for the next (00a4e2a0: `f(a, 1.0f)`
  read `f(a)`). Not fixed.

- **The corpus names the wrong compiler for some Spore rows.** `liftil.py noopt` compiled every row with 15.00 and some
  rows marked 13.10 matched for that reason alone. All 1,389 unmatched 13.10 rows compiled as 15.00: 96 (6.9%) match, 89 of
  them between 0112c000 and 01158000. The other way, 532 unmatched 15.00 rows among the 13.10 ranges (0107c000-01178000,
  011e0000-01210000), as 13.10 without /arch, /fp and /EHsc: 26 (4.9%) match. No goto in any of the 122.

## Can lifted IL be injected into c2?  Partly, and it is not worth building

**The mechanism works.** c2 15.00 is easy to lead past its optimizer: with the call to `GlobalOptimize` replaced by nops (in a
private copy of c2.dll) all 41 of 41 test functions still compile (the code was not run), so C++ with one statement per tuple
reaches Lower nearly unchanged. That is injection without writing tuples, types, symbols or blocks by hand (route A), and
past the front-end files (route B: their IL enters before GlobalOptimize, so it would be rewritten as our C++ is).

**The answer it gives is not the one wanted**, because lift2il's IL is not what c2 had at Lower: it is read from code that
selection, colouring and scheduling have already been over (every register copy a tuple, the scheduled order,
reloads). Feeding it back makes c2 do that work twice. Measured on lifts known to be right:

| what goes in (the benchmark's matching lifts) | gives the original's bytes |
|---|---|
| the lifted IL, one statement per tuple, GlobalOptimize skipped | 1 of 35 (3%) |
| the same, only its CSE, copy propagation and loop passes skipped (`noopt`) | 2 of 35 (6%) |
| the same, c2 as it is | 3 of 35 (9%) |
| the lifter's normal (tidied) C++, `noopt` | 22 of 39 (56%) |
| the same, GlobalOptimize skipped | 8 of 39 (21%) |
| the same, c2 as it is | 39 of 39 (2 more of the run's 41 matches do not match in this harness; not looked into) |

So an injected function that does not match says nothing: 33 of 35 correct readings would not either. (The literal C++ is
an approximation of an injector, c1xx adds its casts; a tuple writer could do somewhat better, not 10 times.)

**What is left of it, `liftil.py noopt`:** one direction is sound. A lift that matches with the optimizer off and not with it
on was read right and says the right thing, and c2's optimizer undoes it. Over the 4,606 DIFF rows of
`sb_box0_spore_o3`: 65 match, 10 of them
wrong-compiler rows (above), so **55 of 4,606 (1.2%)** are lifts proved right that only c2's optimizer keeps from matching:
about as many as match (50). Of 49 tried with single passes off, 18 match (the CSE sweep 12, the loop passes 6, the first
sweep 2, two of them by either); the other 31 need more than one off.

## Lists

Match with the optimizer off only (cl 15.00) (55):

```
00632c60 00632ce0 0064e5d0 00688ed0 006e6d40 006f1e20 00706af0 00706d00 00708d90 007150d0 0076b9a0 007700e0 007e05e0
007ee480 007f62c0 00809db0 00897620 008d94a0 00968c10 00991380 00998200 009dc0f0 00a26450 00a6dfc0 00abbd80 00aef610
00afa380 00ba36f0 00ba7720 00bbcf00 00bc22b0 00c3e0b0 00c452a0 00c61e20 00c771e0 00c8e490 00c9f650 00cee340 00d66d60
00d79000 00de4a70 00e03620 00e154d0 00e2d180 00e91410 00eb3250 00ec5a60 00edfa30 00eeaa90 00f3dec0 00fb2a40 00ff4120
01055130 01065860 012056f0
```

Marked 13.10, match with 15.00 (96):

```
01088410 010888c0 0108f3e0 0111d3c0 0112c640 0112cf50 0112cfa0 0112d0d0 0112d140 0112d1c0 0112d240 0112d2e0 0112d4e0
0112da30 0112da60 0112e5a0 0112eab0 0112eb70 0112f130 0112f340 0112fb50 0112fc10 0112ff40 01130430 01131460 01132320
01132b50 01133020 01133290 01133a20 01133ed0 01134ae0 01136de0 01136e10 01137150 011374f0 011379f0 01137c30 01137c90
01137cd0 01139000 01139390 011393d0 011394b0 01139660 01139770 011398b0 01139d60 01139e10 0113aa50 0113aaf0 0113ac60
0113af90 0113b290 0113b9d0 0113bcf0 0113bd60 0113c130 0113c1d0 0113c380 0113c710 0113c7a0 0113c9d0 0113cea0 0113d710
0113e690 0113e7f0 0113eda0 0113ef00 0113f1d0 0113fd00 0113fec0 0113ff00 011409b0 01140a70 01140ab0 01140b20 01141150
01142900 011433b0 01143430 01148c00 01148e30 01148fd0 0114a470 0114ad10 0114e1b0 0114e580 01155670 01156310 011563b0
01156480 011566f0 011f8400 011fd4d0 011fd500
```

Marked 15.00, match with 13.10 (26):

```
0107dbd0 0107dda0 0107de00 0107de50 0107e640 011294e0 01129b40 01129c70 01159760 011e4db0 011e5870 011e58c0 011eaf10
011f2bc0 011f2e40 011f2f10 011f9560 01200800 01200890 012008d0 012009c0 01200a10 012056a0 012070e0 01207110 01207140
```
