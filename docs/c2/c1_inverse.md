# c1 inverse: from IL back to the C++ that c1xx lowers to it

Goal: for a given IL tuple stream, write C++ that c1xx (plus c2's reader) turns into exactly that stream, by
running c1xx's own lowering rules backwards. Today's lifter writes one statement per tuple and then applies about 40
rewrite passes (tools/il2c.py `Emitter`, tools/il2c_lift.py). Lift-alone matches fall from 41% (<64 bytes) to about
1% (>512 bytes). Feeding the lifted IL straight into c2 (docs/c2/c2feed.md) matches 713 of 1,226 solved functions,
and 66 of them match only when fed. This page is the plan for closing that gap with rules, not more passes.

Words: **IL** is MSVC's tuple stream. **Lifted IL** is our lifter's output. **Lifted C++** is what our writer
makes from it. **MscRVO** is the first c2 hook after c2 reads c1's output (15.00:
`?MscRVOProcessFunc@@YIXPAUtagFUNC@@@Z`). Tags: **[C]** seen in a dump or listing (file named), **[D]** read in the
c1xx or c2 decompile (function and address), **[I]** inferred.

Sources. The notes this page merges are in `work/c1inv/`:
[emitter.md](../../work/c1inv/emitter.md) (the IL writer inside c1xx),
[stmts.md](../../work/c1inv/stmts.md) (statements and control flow),
[exprs.md](../../work/c1inv/exprs.md) (expressions and objects),
[gaps.md](../../work/c1inv/gaps.md) (what the lifted C++ gets wrong on real Spore functions).
The forward rules are in [frontend_il.md](frontend_il.md). The c1xx and c2 decompiles in `work/decomp/` are of the
**14.00** build (base 0x10500000), not 15.00. Every [D] address below is 14.00. All probes ran on 15.00.30729.1
with Spore's flags `/O2 /MD /Gy /EHsc /TP`.

---

## 1. What c1xx's lowering is

**c1xx never builds tuples.** It writes a postfix byte code, the P1 `ex` stream: one opcode byte per tree node,
children first. **[D: op_toil 0x10551900, source file `P1\C\toil.c`]** Each node's attributes follow a descriptor
string in `expdope` (0x10706e88). **[D]** You can see the stream by compiling with `/GL`; the object then carries
`.cil$ex` and the other c1 streams. `work/c1inv/emitter/exdec.py` decodes it. **[C]**

Two layers make the IL we see at MscRVO:

1. **c1xx writes the tree, in postorder.** **[D]**
   - Expressions: `ttoil` 0x10570490 writes one full expression: a line pragma, then `ttoil_1` 0x10550820 (the
     postorder walk: child +0x10, child +0x14, then the node), then ENDEXPR. So the left operand comes first, and an
     assignment is written as address, value, ASSIGN. **[D+C]**
   - Calls: the callee, then CALL, then the arguments. The tree keeps arguments last-first, so they come out right
     to left. **[D+C: p2 f1]**
   - Conditions: `cbranch` 0x10544230. `!` flips the sense. `&&` and `||` recurse and make a label only where the
     short circuit jumps past the next test. A leaf is the compare tree plus BRFALSE or BRTRUE. **[D]**
   - Statements: each construct makes its own labels and writes them where its grammar says: `loop_start`
     0x1052e3b0 and `loop_end` 0x105295e0 (for), `WhileLoopBeforeCondition` 0x10525850, `do_stmt` 0x10517900,
     `switch_stmt` 0x1059cbd0 and `end_switch` 0x10517820, `ReturnStmt` 0x10546210, `CFlow_Goto` 0x10514610,
     `CFlow_Label` 0x105a9920, and `InternalEnterBlock` 0x10566860 / `InternalLeaveBlock` 0x10566e30 for scope
     markers. The parser that calls them is the yacc action switch in `PrimaryParser::Parse` 0x10557e80, which the
     decompile does not cover. Its `if` action was read from disassembly. **[D+C]**
   - c1xx also writes the GOTO to the exit label after each `return`, the exit label itself, ENTRY, FORMAL and
     EXIT, and the line pragmas. **[D: ReturnStmt, InternalEndFunction 0x105742f0] [C]**
   - c1's own temporaries (class temporaries, struct returns, `new`, bool read-modify-write) are opcode 0x9b from
     `BuildTempSymbol` 0x10525aa0. They show up as `sN` symbols in c2. **[D+C: p5 t2]**

2. **c2's reader turns the postfix stream into tuples.** `RdrGetTuples` (c2 0x10bce2a0) is a stack machine over the
   byte code. It makes **every** `tN` temp, every OPCMP+OPBRANCH pair, OPQUESTION for a compare used as a value, the
   OPARG/OPCALL tuples, the branch form of `&&`/`||` values and `?:`, and the switch selector copy. It also moves
   things: an assignment's value is put before its address (`RdrAssign` 0x10bd2530), `x op= v` computes the address
   twice (`RdrOpEq` 0x10bd2400), and postfix `++` goes to a post-list emitted after the full expression
   (`RdrAppendPostList` 0x10bd99d0). **[D+C]** Embedded assignments are hoisted before the expression, most likely
   by the same reader's pre-list (`RdrInsertPrelist` 0x10bd98b0). **[I: not traced per opcode]**

So **inverting MSVC's IL is two steps**: undo the reader's moves (they are few and listed in emitter.md §8), then
undo `toil`, which is close to a 1:1 postorder walk of the C++ tree. **[D+C]**

Numbering. c1xx has one key counter (`DAT_10742bb8`) for symbols, labels and its temporaries. Those keys never
reach the tuples. **[D]** c2's temps start at `t64` and are numbered in the order the reader reads P1 nodes, not
in the order the tuples end up. So `tN` order follows the C++ postorder. **[C: p1 e6, p3 v1/v2]** Two streams with
the same tuples and different numbering gave the same code in the one case checked. **[C: p3keep/p3.asm]**

---

## 2. The inverse rules (IL pattern -> C++)

Merged from the four notes. "Unique" = yes when no other spelling gives this IL; otherwise the column lists the
spellings that give identical IL (any can be written) or says what decides. **c2's later passes erase some of
these differences**; section 3 says which ones matter for code.

### 2.1 Statements and control flow (read at MscRVO)

`cb(c, L, s)` = c1xx's `cbranch`: branch to L when c == s.

| id | IL shape | C++ | unique? | tag |
|---|---|---|---|---|
| S1 | `cb-run(L,0); A; L:` | `if (c) A` | yes, up to `!` / De Morgan / relation-vs-negated-relation, and how a chain of one operator is grouped | [C: stmts p1, rnd1] [D: cbranch] |
| S2 | `cb-run(Le,0); A; goto J; Le: B; J:` | `if (c) A else B` | yes. The `goto J` is written even when A already ends in a jump | [C: stmts p1 a1..a3] |
| S3 | `cb-run(Le,0); goto J; Le: B; J:` | `if (c) {} else B` | yes at MscRVO; same as `if (!c) B` after c2's flow graph | [C: stmts p1 b1/b2] |
| S4 | leaf: `OPCMP x,y; [postfix ops]; OPBRANCH(cc)` | leaf `x REL y`; postfix ops between CMP and BRANCH are `x++`/`x--` inside the leaf | yes; operand order is kept (`0 != a` is `OPCMP 0,a`) | [C: stmts p3 d4, p5 x2] |
| S5 | leaf `OPCMP v,0; OPBRANCH(e)` with no relation in c1 | `if (v)` | the reader adds the compare | [C: emitter p3 m1] |
| S6 | condition run of several leaves | `&&` / `||` tree, rebuilt by stmts.md §3.1 (try each split point) | unique split for a given run | [C: 320 of 320 random functions] [D: cbranch] |
| S7 | `Lt: cb-run(Le,0); B; goto Lt; Le:` | `while (c) B` (same IL as `for (;c;) B`) | write `while` | [C: stmts p3 w1..w5] [D: WhileLoopBeforeCondition] |
| S8 | `Lt: OPCMP 1,0; OPBRANCH(e) Le; B; goto Lt; Le:` | `while (1) B` | yes: the constant compare is kept | [C: stmts p3 w6, 14.00 and 15.00] |
| S9 | `Lt: B; goto Lt; Le:` | `for (;;) B` | yes | [C: stmts p3 w7] |
| S10 | `i; goto Lt; Lc: n; Lt: cb(Le,0); B; goto Lc; Le:` | `for (i; c; n) B`: the increment is written **before** the test | yes, up to where `i` is written | [C: stmts p3 f1] [D: loop_start, loop_end] |
| S11 | `Lt: B; Lc: cb-run(Lt,1); Le:` | `do B while (c);` (all three labels written even if unused) | yes | [C: stmts p3 d1..d6] [D: do_stmt] |
| S12 | `goto` to the innermost loop's continue label / exit label | `continue;` / `break;` | yes | [C] |
| S13 | `cb(c,Le,0); goto X; Le:` | `if (c) break;` (or continue / return / goto): a jump statement is never folded into the branch | yes | [C: stmts p3 f3, p5 x1] |
| S14 | `OPRET v; goto Lexit` | `return v;` (c1 never merges returns) | yes | [C] [D: ReturnStmt] |
| S15 | `goto Lexit` not after a return | `return;`; in a void function the last `goto Lexit` before `Lexit:` is the fall-off (always written); a non-void function never has one | yes | [C: stmts p2 f1..f5] [D: InternalEndFunction] |
| S16 | `goto P; goto L ... P: goto L; L:` | a forward `goto L;` (every forward goto gets a pad, inside a scope or not); a backward goto is direct | yes | [C: stmts p5, p8] [D: CFlow_Goto] |
| S17 | `OPASSIGN t <- sel; dispatch; L1: B1 .. Ln: Bn; goto Lb; Lb:` | `switch`; cases in label order; always a dead `goto Lb` at the end | case order is lost for compare-chain switches after c2 | [C: stmts p4 s1..s11] [D: switch_stmt, end_switch] |
| S18 | `t = 1; goto J; Lf: t = 0; J:` after a cb-run | `a && b` used as a value (`t = 0` first: `||` or a leading `!`) | modulo De Morgan | [C: stmts p2 v1..v5] [D: RdrShortCircuit 0x10bd7420] |
| S19 | branches + two `OPASSIGN t <-` (compiler temp) | `c ? x : y` with a non-constant arm | a named local in place of t = `if/else` into that local | [C: exprs e3 q1/q4] [D: RdrQuestionOp 0x10bd5e30] |
| S20 | `OPCMP; OPQUESTION(cc) t <- 1, 0` | a relation or `!` used as a value; also `c ? 1 : 0` | identical spellings | [C: exprs e3 b1..b6] |
| S21 | statement `c ? f() : g()` | branch form with a dead temp in each arm; not the IL of `if (c) f(); else g();` | yes | [C: stmts p5 q1/q2] |
| S22 | `OPBLKSTART <word>` / `OPBLKEND` | a `{}` scope; the word is non-zero when the block declares a variable | yes | [C: stmts p6, exprs e1 n1/n2] [D: InternalEnterBlock] |

At MscRVO these rules are an **exact parse**: on 320 random marker programs the forward model gave the real IL for
320 of 320, and the inverse parser's C++, compiled again, gave the same IL for 320 of 320. **[C: stmts.md §1, §3,
`stmts_model.py check`]**

### 2.2 Expressions

| id | IL pattern | C++ | unique? | tag |
|---|---|---|---|---|
| E1 | a `tN` with one definition and one use | an interior node of the tree: put its expression into its user. Leaves (variables, `[p+k]`, constants) never get a temp | doing this for every such temp rebuilds c1's tree | [C: exprs e5 k1/k3/k4; roundtrip §5] |
| E2 | a tuple whose result is not a temp (store, OPRET, branch, void call, OPARGs + OPCALL) | the root of a full expression | `a;`, `a + 1;` leave nothing | [C: exprs e3 u1..u3] |
| E3 | `OPASSIGN _x <- tN`, later reads of `_x` | a named local. Same temps, same order as the folded form, but **different IL and different register allocation** | a choice, not a free rewrite | [C: exprs e1 n1/n2/n3; gaps class N] |
| E4 | stream order inside one tree | left, right, node; call args last-first each followed by its OPARG; `L = R` is R then L's address; `x op= v` and `++` are address first | the tree's postorder | [C: exprs e1, e2 m12] [D: ttoil_1, RdrAssign] |
| E5 | a call order that the tree's postorder cannot give | keep a named local for each value computed early (`int t = ga(); return gb() - t;` is not `gb() - ga()`) | forced | [C: exprs e5 r1/r2] |
| E6 | `OPASSIGN v <- ..` ahead of a full expression that then re-reads v | an embedded assignment or prefix `++`, **or** separate statements: identical IL. Write separate statements | identical | [C: exprs e2 m14, e5 a3/a4] |
| E7 | `v = v + 1` right after a full expression that read v (old value copied to a temp if used) | postfix `v++` inside the expression, or a separate statement: identical IL | identical | [C: exprs e2 m4/m5] |
| E8 | two identical pure chains feeding the load and the store of one lvalue | one lvalue in `x op= v` / `x++` | yes | [C: exprs e5 d4, e4m o7] [D: RdrOpEq] |
| E9 | two identical pure chains feeding the vptr load and `this` | one object expression of a virtual call | yes | [C: exprs e4m o5, e5 d1/d2] |
| E10 | `OPASSIGN tA <- tB`, tA read several times | an expression with a call, written once, that C++ needs twice (`a[ga()] += 1`, `gv()->f(x)`) | yes | [C: exprs e2 m1..m3, e5 d3/d5] |
| E11 | two identical chains anywhere else | two textual copies (c1 never shares a temp). One named local read twice is other IL | c2 question which gives the code | [C: exprs e6 x1/x2] |
| E12 | a `tN` read after another statement's root | does not happen in MSVC's IL: a value read by two statements is `_x` or `sN` | [I: no probe showed one] | [I] |
| E13 | `OPADD k, x` with the constant on the left | a folded `const` array element (`KA[1] + a`); `1 + a` gives `OPADD a, 1` | the only spelling found | [C: exprs e3 l1/l2] |
| E14 | `OPADD v <- v,k; OPASSIGN v` | `v += k` = `v = v + k` = `++v` (k=1) | identical; c1 writes `++x` as `x += 1` | [C: emitter p2 f5] |
| E15 | `OPMUL i,S; OPADD p,t; [t+0]` | `p[i]` = `*(p+i)` = `i[p]` | identical; a `char*` base has no MUL | [C: frontend_il 2.11] |
| E16 | `OPADD base,off; [t+0]` | a field access | identical to pointer casts | [C: frontend_il 2.11, 3A.1] |
| E17 | `OPSUB; OPSHR t, log2(S)` | pointer difference `q - p`; `/ S` by hand is OPDIV | yes | [C: frontend_il 2.12] |
| E18 | `OPNEG`, `OPNOT`, `OPXOR x,-1`, `OPSUB 0,x`, `OPSHL x,1` ... | the operator the opcode says: c1 does no algebra | each unique | [C: frontend_il 2.10] |
| E19 | only the type word changes | same-size casts, `static_cast`, enum <-> int | identical; write none unless the type is needed | [C: frontend_il 2.13] |
| E20 | `OPCONVERT :1004 <- x:1001` | reading a `char` (promotion or cast) | identical | [C: exprs e3 c1..c5] |
| E21 | a narrow view `t~tM:1001` / `sN:1001` on a store | an implicit narrowing on store (or the cast) | identical | [C: exprs e3 c1/c2] |
| E22 | `OPCONVERT :5008` per float operand, op in double, convert back | `float` arithmetic at `/fp:precise`. A written `(double)` cast adds OPPAREN | yes | [C: exprs e3 f1; roundtrip §5 f1/f4] |
| E23 | `OPCMP a,0; OPQUESTION t:2001 <- 1,0` | conversion to `bool` | identical spellings | [C: exprs e3 b2] |
| E24 | a compare of two constants | a literal condition (`if (0)`, `do {} while (0)`); c1 keeps it | yes | [C: stmts p1 c1..c4] |
| E25 | shift count's type word on a mask expression | bit-field (int count) vs hand mask (unsigned count) | yes | [C: frontend_il 2.20, 14.00 only] |
| E26 | line field | the line of the statement's first token for all its tuples; c2 does not need it | - | [C: exprs e6 x3] |

### 2.3 Objects, calls, EH

| id | IL pattern | C++ | unique? | tag |
|---|---|---|---|---|
| O1 | args; `t1 <- [obj+0]`; `OPARG obj`; `OPCALL [t1+off]` (memory operand) | `obj->f(args)` virtual | the vptr / `this` order varies; rule not found | [C: exprs e5 d1, e6 x4] |
| O2 | `OPARG p; OPCALL ?f@A@@` direct to a virtual | `p->A::f()` or a call on a named object | identical | [C: exprs e7 c4] |
| O3 | `OPCMP p,0; OPBRANCH(e); t <- p + k; .. t <- 0` | derived-to-base conversion to a base at offset k | identical spellings | [C: exprs e7 c1] |
| O4 | `OPADD p, k` used as `this`, no null check | call through a non-primary base | [C] | [C: exprs e7 c3] |
| O5 | `OPMBASSIGN` pair | whole-struct copy (`*d = *s`, constant `memcpy` at /Oi) | identical | [C: exprs e4m o3] |
| O6 | `sN` field views of a local struct | `P p; p.a = ..` or `P p = {..}` | identical | [C: exprs e7 r1] |
| O7 | `OPARG &sN; OPCALL ??0K; OPPUSHSTATE eh{fl=3}` .. `OPDTORACTION` | a class temporary `K(x)` (`fl=1`: a named object) | `K k(x)` = `K k = x` = `K k = K(x)` | [C: exprs e4 s3, e4m o9/o10] |
| O8 | `sN <- value; OPDTORACTION; OPRET <- sN` | `return expr;` with a destructible object alive | the `sN` is not a local | [C: exprs e4m o9] |
| O9 | guard bit test + `OPPUSHSTATE` + init + `OPPOPSTATE` | `static T n = expr;` in a function | never a hand flag | [C: exprs e4 s1] |
| O10 | `??2; sN <- t; [ctor or memset 173]; t <- sN / t <- 0` | `new K(args)` / `new P()` / `new P` | each distinct | [C: exprs e7 n1..n3] |
| O11 | `sN <- p; if (sN) ??_GK(sN, 1)` | `delete p` (`if (p) delete p;` same code) | identical | [C: exprs e7 n4] |
| O12 | OPARGs + OPCALL, defaults filled in | any call; `inline`, defaults, convention are not in the caller's IL | - | [C: frontend_il 4.1..4.8] |
| O13 | `OPSUB ecx <- ecx N; OPGOTO f` on the physical register | an adjustor thunk: a class that inherits one virtual from two bases, the second at N. No plain function gives it | yes | [C: gaps thunk probes] |

### 2.4 Spelling rules for code (from real functions, gaps.md)

These are not about the IL c1 writes; they are which IL-level choice gives the target's code. Each was shown by a
probe that MATCHes the Spore bytes. **[C: gaps.md, one or more functions each]**

| id | lifted IL / code shape | write |
|---|---|---|
| G1 | a lifted temp used once, or a copy of another temp | inside the using expression, not a named local (E1 over E3). 4 of 15 sampled rows |
| G2 | a memory or global value used several times with no store between | re-read at each use; do not cache it in a local |
| G3 | a value kept across calls or blocks | a named local is fine (00922270) |
| G4 | a return block in the fall-through after each test | an early `return K;` per test. Several paths jumping to one exit at the end: `goto done;` + one return |
| G5 | pointer + down-counter loop (c2's strength-reduced form) | the indexed `for` over the array |
| G6 | a stored location read back right after | a plain read, never `volatile` (it changes the points-at set and the schedule) |
| G7 | 0/1 result, `xor al,al` on another path | a `bool` function; bit test as `(x & mask) != 0` |
| G8 | `sub ecx,N; jmp f` | O13 (the thunk class) |

---

## 3. Design of the inverse writer

### 3.1 The pipeline

```
lifted IL (at Lower, after all of c2's passes)
  -> N: normalise to c1-style IL          (undo what c2 did that c1 never does)
  -> S: control structure                 (blocks -> statements; stmts.md §5)
  -> T: expression trees                  (fold temps; exprs.md §3.5)
  -> W: spelling                          (section 2 tables, one canonical spelling per class)
  -> C++
check: compile, dump at MscRVO, compare with the normalised IL  (work/c1inv/roundtrip.py)
check: c2's phase-2 order at LgBuildLoopGraph equals the fed lifted IL's (stmts.md §5)
check: lbench score against the original bytes
```

**N: normalise.** Lifted IL comes from machine code, so it shows c2's optimiser, not c1. Make it look like
something c1 could have written, keeping the dataflow:
- every value read by two statements becomes a named local (E12); every other value stays a temp;
- c2's loop forms back to source loops: unrotate a guard copy of the bottom test, undo strength reduction (G5),
  move loop exits moved by `LgRemoveBreakBlocks` back to their branch (stmts.md §5 steps 1-2, from layout.md);
- returns split back per path (c1 never merges returns, S14), unless the code shows a single exit (G4);
- virtual calls keep their memory-operand callee (O1). Today's lifted IL loads the slot into a temp, which is not
  c1's form and makes fed code wrong (gaps 00edcf30) **[C]**;
- adjustor thunks are O13, not functions.

**S: control structure.** Two parts:
- For MSVC's own IL (with c1's dead gotos, pads and labels) the inverse is an exact parse, already built and
  measured: `stmts_model.Inv`, 320 of 320. **[C]**
- Lifted IL has none of those markers. The target is then c2's phase-2 order (stmts.md §4), and the structurer is
  the 6-step algorithm of stmts.md §5: build the loop forest, structure acyclic regions with the orientation rule
  (two or more condition leaves: the graph decides the arm order, not the spelling), map jumps to return / break /
  continue, and check each candidate with the forward model `Fwd` + `phase2`, which needs no compile. The
  position-based prototype recovers 109 of 185 non-trivial switch-free functions exactly, and all 109 compile back
  to c2's order. **[C]** The misses need the graph-based loop forest (step 3).

**T: expression trees.** exprs.md §3.5:
1. split at roots (E2); fold every single-definition single-use temp into its user (E1), **only when the user
   takes its operands off the top of a stack in its own evaluation order** (E4). Otherwise keep a local (E5);
2. collapse copy temps read twice (E10) and identical pure chains on a load/store or vptr/`this` pair (E8, E9);
3. rebuild `?:`, `&&`/`||` values and `new` from multi-definition temps (S18, S19, O10);
4. keep embedded assignments, prefix and postfix ops as separate statements (E6, E7);
5. named locals: keep where the lifted IL has a value across statements (E12, G3); fold where it does not (G1).

**W: spelling.** One canonical spelling per "identical" class in section 2. The choice cannot change the IL, so
the writer should never search over it.

### 3.2 What is local and composes, and what needs search

Local rules. Each looks at one tuple, one tree or one construct, and their results compose. So the cost grows with
function size and the hit rate should not fall with size the way lift-alone does today. **[I]**
- all of T (E1..E26): a tree is folded on its own, and E4's stack check is a linear scan;
- all of W;
- S at MscRVO (the parse is linear);
- the exit rule (S14, S15) and the condition inverse (S6, a split search over one condition's leaves);
- N's rules that are pattern rewrites (vcall memory operand, thunks, E12 locals).

Needs search, but bounded and checked without compiling:
- S on lifted IL: then-vs-else with a join, `for` vs `while`, where an increment goes, switch case order. Each
  choice is checked by `Fwd` + `phase2` in microseconds; only the winner is compiled (stmts.md §5 step 6);
- undoing c2's loop passes (N): when the guard is not a copy, `do` vs a `for` whose first test was proved true.

Needs search against the target's code (a c2 question, not c1):
- named local vs folded temp where the lifted IL does not decide (E3): each changes register allocation;
- two copies vs one local for a pure value read twice (E11);
- the open gaps classes (placement-new bias, address CSE, a re-read c2 proves redundant).
These are the only places where compiling candidates is needed, and each is local to one value. **[I]**

### 3.3 How this relates to tools/il2c.py and il2c_lift.py

`il2c.Emitter` writes one statement per tuple and makes every temp a local. That is E3 applied everywhere, which
section 5 shows is never c1's IL: 0 of 139 functions it can write come back the same. **[C]** Its `structure()`
is a position-based if/else/do finder that does not know c1's grammar (S1..S22), so even with folded expressions
35 functions differ only in scope markers and 18 more in labels and gotos. **[C: §5]** Plan:

| today | becomes |
|---|---|
| `Emitter.stmt` per-tuple spelling (operands, casts, calls, vcalls) | W, kept: it already spells single tuples correctly |
| `Emitter.args` (OPARG folded into the call) | a special case of E1; generalised |
| `il2c.structure` | replaced by S (the T1/T2 parse at MscRVO, the stmts.md §5 structurer for lifted IL) |
| `foldtmp.fold`, `arg_loads`, `_inline_single`, `nest_calls`, `nest_getters`, `squares_in_place` | E1 with the E4 order check (one rule; today they are 6 passes with their own guards) [I: from their docstrings] |
| `tern_temps`, `bool_return`, `new_temps`, `up_casts`, `cc_form`, `new_barriers` | S18, S19, S20, O3, O10 (rebuild from multi-definition temps) [I] |
| `merge_returns`, `one_return`, `else_return`, `value_returns`, `joinret` | S14/S15 plus G4 (where returns go) [I] |
| `sub_switch`, `switch_temp` | S17 (switch from the reader's compare chain) [I] |
| `adjustor_thunk` | O13 [C: gaps] |
| `inc_form`, `in_place_sub`, `dec_test`, `select_add`, `call_last`, `rot_order`, `step_down`, `step_first` | E4/E14 spelling choices plus G-rules; each to be checked against a rule here and kept only if it encodes a c2 effect [I] |
| `degoto` | mostly not needed once S maps jumps (S12, S13, S16); kept for what S cannot place |
| EH writers (`eh_unit`, `eh_scoped`, `eh_local*`, `eh_new`, `eh_try`, `eh_placement`) | O7..O11; EH block shapes are not mapped yet (stmts open questions) |
| frame, slot, register and scheduling passes (`frame_objects`, `escaped_objects`, `param_homes`, `restrict_*`, `*_barriers`, `ptr_loads`, `vt_ptrs`, `member_order`, `block_locals`, `byte_locals`, `x87` ones) | stay: they encode c2 back-end effects, which c1's rules cannot see. They become the search levers of §3.2 |

So roughly: the expression and statement passes collapse into the T and S rules; the back-end passes stay as
levers. Which pass falls in which group is read from docstrings and is **[I]** until each is run through the round
trip.

---

## 4. Plan (ranked)

Each milestone has a check that gives a number.

1. **Round trip on probes: MSVC's IL -> C++ -> same IL.** (started, §5)
   - Writer: `fold` (E1 with the E4 order check, plus the exit rule S14/S15), then add S via `stmts_model.Inv`,
     then E8..E10 (copy temps, duplicate chains), S18..S20 (OPQUESTION, `&&` values, `?:`), E7 (postfix), E22
     (no written `(double)`), E13.
   - Check: `roundtrip.py` over every probe in work/c1inv (and tests/data/rules/RE_*.cpp): `same` count. Today
     54 of 151; the target is every function without EH.
2. **Round trip on real functions with known source.** The same harness on Spore functions that spore-decomp
   matched (their own source compiled, then dumped): IL `same` rate by size bucket. This is the test that rules
   compose: the rate should not fall with size. **[I: the goal]**
3. **The writer on fed lifted IL.** N in front of the writer. Check: for the 66 fed-only rows (minus the 27
   thunks, gaps.md), is c2's phase-2 order of the C++ equal to the fed lifted IL's (stmts.md §5), and does lbench
   MATCH? Start with the 15 sampled rows and gaps.md's hand fixes as expected answers. First fix the lifted IL
   defect (vcall slot in a temp) and re-score the 4 fed-DIFF rows.
4. **Held-out lift-alone.** Swap the writer into il2c_lift behind a flag; run bsmall + bench500 first, the full
   held-out 1,500 only once those gain. Check: held-out matches by size bucket against today's 41% / ~1%.
5. **Retire passes.** For each il2c_lift pass in §3.3's "becomes a rule" rows: turn it off and check that the
   benchmark does not drop. A pass that still matters is either a missing rule here or a c2 lever.

---

## 5. First piece: `work/c1inv/roundtrip.py`

```sh
uv run work/c1inv/roundtrip.py SRC.. [--func SUB] [--writer identity|il2c|fold] [--keep DIR] [--json OUT] [-v]
```

For each file: one traced compile dumps every function's IL at MscRVO. The writer makes a new body per function,
all bodies go into one unit, that unit is compiled and dumped the same way, and each function's two ILs are
compared. Normalising covers only numbering: tuple addresses and line numbers are dropped; temps, `sN`, user
variables and labels are renumbered by first appearance (each kind on its own); OPENTRY/OPEXIT operands are dropped;
scope-marker words are kept as zero / non-zero. Results: `same` (all lines, scope markers too), `same-tuples` (only
the scope markers differ), `diff`, `unsupported`, `cl-error`. At most 2 compiles at a time; a function whose body
does not compile is put back and the unit is compiled again.

Writers: `identity` (a control), `il2c` (tools/il2c.py's Emitter as is), `fold` (the Emitter plus rule E1 with the
E4 stack-order check, plus S14/S15: drop the `goto exit` after a return and the exit label).

**Measured** on 11 probe files from the map agents (exprs e1, e2, e3, e5, e6; emitter p1..p4; stmts p1, p3), 151
functions. **[C: work/c1inv/roundtrip/{identity,il2c,fold}.txt and .jsonl; units in work/c1inv/roundtrip/units/]**

| writer | same | same-tuples | diff | unsupported |
|---|---|---|---|---|
| identity | 151 | 0 | 0 | 0 |
| il2c | 0 | 0 | 139 | 12 |
| fold | 54 | 35 | 50 | 12 |

- The control is exact, so the normalisation hides nothing it should not. **[C]**
- il2c's Emitter never gives the same IL: every temp becomes a named local (`OPASSIGN _t <- tN`), which is E3.
  **[C]** The 12 unsupported are 11 OPQUESTION (a compare used as a value, S20) and 1 OPSWITCH. **[C]**
- With two c1 rules added (E1 folding and the exit rule), 54 functions come back identical, all 11 of exprs e1
  among them, and 89 of 151 have identical tuples. **[C]**
- The 35 `same-tuples` all have control flow: `structure()` puts braces and declarations where c1 had none. S at
  MscRVO (`stmts_model.Inv`) is the fix. **[C for the count; I for the fix]**
- The 50 `diff`, grouped by what the original IL has (feature counts, not checked one by one): 18 control flow
  only; 10 a temp read twice (copy temps E10 and virtual-call objects E9: e2 m1..m3, e5 d1..d6, e6 x4/x5); 10
  multi-definition temps (`?:`, `&&` values: S18/S19); 4 float (the Emitter's `(double)` casts add OPPAREN, E22:
  e3 f1/f2/f4..f6); 4 narrow types (E20/E21); 3 others, which are postfix order (E7: e2 m4/m5) and the
  constant-left add (E13: e3 l2). **[C: diffs in the jsonl]**
- Cost: each file needs 2 traced compiles (more if a body fails to compile). A cold traced compile of e1 took about
  17 s; repeat runs of an unchanged unit come from c2trace's cache, and the three-writer run over the 11 files took
  under a minute. **[C]**

## 6. Open questions

- The statement actions in `PrimaryParser::Parse` (0x10557e80..) are not decompiled; only `if` was read from
  disassembly. else / goto / break / continue / return were seen only in streams. **[C]**
- The 15.00 c1xx is not decompiled. The 14.00 and 15.00 streams match in opcodes for p1; 15.00-only paths are not
  checked. **[C]**
- Which P1 opcodes feed the reader's pre-list and post-list (E6, E7): read `RdrOpEq`, `RdrAssign`,
  `RdrBinaryOp`. **[I]**
- The vptr / `this` order of virtual calls (O1) and the key each virtual call skips. **[C: seen, not explained]**
- E12 needs a counter-probe (a reader temp read across statements).
- Does `tN` numbering alone ever change code? One case did not. A case with register pressure would decide. **[C]**
- Steps 1-2 of the lifted-IL structurer (undo rotation, exit moves, tail merges) are from layout.md and not
  re-measured. Switches are not in the order inverse. EH block shapes are not mapped. **[C]**
- gaps.md's open rows (007af670, 00e32c80, 00de53d0) and the 51 of 66 fed-only rows not sampled.

## Corrections

From the adversarial check ([check.md](../../work/c1inv/check.md); probes in `work/c1inv/probes/check/`, 15.00,
Spore flags). The sections above are unchanged.

- **§3.1 S, orientation rule (and stmts.md §4/§5 step 4).** The claim was that with two or more leaves the graph
  decides the arm order, not the spelling. That is wrong for mixed trees. `if ((a||b) && c) X else Y` and
  `if ((!a&&!b) || !c) Y else X` give different phase-2 orders at LGB. Same-operator chains (`a&&b&&c`,
  `a||b||c`) and `a && (b||c)` did not depend on the spelling. `Fwd` + `phase2` predicts all four mixed cases
  correctly, so always check the arm orientation with the model and never decide it by the rule. **[C: check/co.cpp,
  orient.txt, orient_model.py]**
- **S8.** `while (1)`, `for (;1;)` and `while (true)` give identical IL. The row's "yes" holds only for the class:
  `while (1)` is still different from `for (;;)`. **[C: check/cs.il w1..w4]**
- **E1.** Leaves do get a temp in one case: each volatile read is `OPVOLATILEASSIGN t <- x`. Such a temp has one
  definition and one use, so it folds back into its user as a read of a `volatile` variable. **[C: check/ce.il l1]**
- **E8.** The spelling is not unique: `a[i] = a[i] + 1`, `a[i] += 1` and `a[i]++` give the same stream after
  renumbering. Only the raw temp keys differ, and the code was the same. **[C: check/ce2.il m1..m3, ce2.asm]**
- **E14.** This holds for `int`, `unsigned`, pointers and `float`, not for `char` and `short`. There `++c` / `c++`
  is an `OPADD` in the narrow type with no `OPCONVERT`, while `c += 1` and `c = c + 1` promote to int and store
  through a narrow view. The IL differs; the code was the same in the probe. **[C: check/ce.il n1..n5, ce.asm]**
