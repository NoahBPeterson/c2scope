# Synthetic PowerPC alignment regression suite (6251)

Self-contained, deterministic regression suite and accuracy report for the
PowerPC scheduling-region aligner used by `schedwant --asm-vs` / `--image` on
the Xbox 360 builds.

It covers both implementations of the same algorithm:

| id | implementation |
|---|---|
| `research` | [aligner.py](../alignment/aligner.py) (alliebyte's study aligner) |
| `ppcalign` | [tools/x360/ppcalign.py](../../../tools/x360/ppcalign.py) (c2scope adaptation) |

All inputs are synthetic PowerPC instruction words, listings and trace regions
defined in `fixtures.py`. No compiler, XDK/SDK, game image, private corpus,
network access or third-party package is used. `report.json` is the checked-in
baseline report.

## Usage

Run from the repository root (`research/6251/regression` is the working
directory of the scripts; paths inside are resolved from the repository):

```sh
# human summary + full deterministic report
uv run --no-sync python -B research/6251/regression/run_regression.py

# write the machine-readable report
uv run --no-sync python -B research/6251/regression/run_regression.py \
    --json research/6251/regression/report.json

# JSON only on stdout; useful for CI or diffing
uv run --no-sync python -B research/6251/regression/run_regression.py --json -

# one implementation / a subset of cases
uv run --no-sync python -B research/6251/regression/run_regression.py \
    --impl ppcalign --case variant_8153_ --json -

# list registered cases
uv run --no-sync python -B research/6251/regression/run_regression.py --list

# test the suite itself (36 tests): fixture encoding, accounting, scoring,
# helper edge cases, build-table probes, CLI exit codes, report determinism
# and ppcalign_bench's independent scoring-oracle controls
uv run --no-sync python -B -m unittest discover -s research/6251/regression -v
```

The runner uses only the Python standard library and re-executes no compiler.
`--no-probes` skips the three short subprocesses that verify `ppcalign`'s own
build-table loading.

## Scoring-oracle controls (`ppcalign_bench`)

The regression report includes `scoring_controls` (13 deterministic synthetic
checks in `scoring.py`), and any failed check is a suite regression (exit 1).
They cover `tools/x360/ppcalign_bench.py`'s independent scoring oracle:

* **Relocation-aware truth.** `rows_of(case)` still returns a list of
  `(differs, ours, theirs)` tuples for compatibility, but as a `ScoreRows`
  subclass it also carries raw `words`, `orig`, `relocs` and `base`.
  `reversed_pairs(spot, rows)` uses each moved word's **own** relocation mask
  against the raw original candidates, never the destination slot's mask
  (fixes the false `WRONG reordered` on relocated/unrelocated swaps).
  Plain tuple row lists keep the original text-equality path.
* **Ambiguity is never success.** A word-count mismatch, repeated/ambiguous
  relocation-masked candidates, an unchanged identical twin, an unplaced
  region, or an unverifiable moved relocation target makes
  `reversed_pairs(...)` return `None`. A non-abstaining verdict there is
  `WRONG`; an abstention is reported with its specific reason.
* **Diagnostics keep `compare().why`.** When the oracle returns `None`,
  `score_order` now emits
  `original not a plain permutation here: abstain (<compare why>)` instead of
  discarding the reason. This preserves distinctions such as
  `different word counts`, `not placed: fits nowhere`,
  `a relocated word has another target`, `repeated word`,
  `not a permutation inside the region`, and moved-target/uncheckable
  reasons.
* **Residual limitations.** The oracle is a structural word/relocation check,
  not a semantic or instruction-model equivalence proof: it cannot verify
  symbols without an embedded address (`target_ok -> None`), cannot resolve
  masked target differences on unmoved unknown-symbol relocations beyond the
  aligner's own "resolves elsewhere" rule, and places dependence-edge
  reversals in the aligner (`compare().why` preserved as an abstention). It
  intentionally reports `None` for ambiguous masks rather than guessing a
  permutation. `research/6251/alignment/benchmark.py` / `truth.py` are the
  upstream study copies and are intentionally unchanged; only the c2scope
  `ppcalign_bench` path has the fixes.

### Exit status

| code | meaning |
|---:|---|
| `0` | every case matched its recorded `Place`/`Verdict` expectation, no unexpected `WRONG` outcome, every build-table probe matched, all findings covered |
| `1` | regression: expectation mismatch, unexpected wrong placement/order verdict, uncovered finding, or failed build-table probe |
| `2` | usage or harness error (bad option, import failure) |

`--case` filters the cases that run, but findings coverage is always computed
over the whole catalog so a filtered debugging run is not a false regression.
A regression report still contains the complete per-case details; CI should
check the exit status and/or `exit_code` and `regressions` in the JSON.

## Case catalog

`fixtures.py` defines 61 cases (69 region slots per implementation). Every case
records the exact expected `Place(lines, how, why)` and
`Verdict(status, why, lines, wanted, pairs)` for both implementations, plus:

* `category`: `positive`, `abstention`, `edge`, `negative_control`, `variant`,
  `known_limitation`;
* `findings`: identifiers from the `FINDINGS` catalog (see below);
* `port_hint`: the rule or check a future C++ matching integration must port;
* `truth_lines`: the real placement of the region in the code, used to classify
  an actual placement as `correct`, `wrong` or `abstain` independently of the
  expected outcome.

Variant cases use `overrides` where the c2scope adaptation deliberately differs
from the study aligner:

| case | `research` | `ppcalign` |
|---|---|---|
| `unmoved_reloc_other_target_research_same` | `same` (a relocated word that differs only in masked call-target bits) | `abstain: a relocated word has another target` |
| `variant_8153_vspltisw128_without_vr0` | abstain (`fits nowhere`, registers) | placed |
| `variant_8153_rlwimi_written_source_last` | abstain | placed |
| `variant_8153_lwsync_ignores_constant` | abstain | placed |
| `variant_8153_mftb_ignores_constant` | abstain | placed |
| `variant_8153_symbol_in_s0_note` | abstain | placed |

`known_limitation` cases (`known_limit_damaged_trace_region_alone`,
`known_limit_foreign_region_alone`) record documented false placements. They
pass while the limitation reproduces and are counted as
`wrong_expected_known`, never as a clean placement or as an unexpected
regression. If a future change fixes one of them, the expectation no longer
matches and the suite fails until the baseline is updated deliberately (see
`test_improved_known_limitation_is_flagged_as_changed_baseline`).

### Findings catalog (`F01`–`F18`)

The finding IDs summarize the behavior measured in the alignment study
(`../alignment/benchmark.txt`, `heldout.txt`, `upstream.txt`) and the c2scope
adaptation in `docs/c2/port-x360-6251.md` section 5.4. Every ID has at least
one case and the report lists the mapping.

| id | finding / regression contract |
|---|---|
| `F01-codeless-slot` | code-less nodes emit no word, keep their issue slot, are never matched |
| `F02-unique-or-order` | placement must be unique, or unique once regions are kept in trace order without overlap |
| `F03-permutation-only` | only a plain permutation inside a placed region is accepted as a reorder |
| `F04-relocations` | relocated fields are masked; moved relocated words must resolve to the traced symbol (`bl`, REFHI, REFLO); unknown/uncheckable targets abstain |
| `F05-unmoved-reloc-target` | c2scope-only: an unmoved relocated word that resolves to another target abstains |
| `F06-dependence` | a reversal that turns round a data-dependence edge (`type & 1`) abstains; other bits do not block |
| `F07-repeated-words` | duplicate words, including a twin that stayed put, abstain as ambiguous |
| `F08-word-count` | a different word count abstains before comparison |
| `F09-region-alone-limit` | documented limitation: damaged/foreign trace placed alone can falsely fit; with all function regions it abstains |
| `F10-code-doubled` | doubled code makes every region ambiguous and abstains |
| `F11-most-trace` | when more regions fit nowhere than fit, a fitting region is also abstained as "most of the trace does not fit this listing" |
| `F12-trace-order-conflict` | regions that fit only in the opposite trace order abstain as a trace-order conflict |
| `F13-build-boundary` | boundary and opcode names come from the selected build table: `0x293` on 6251, `0x295` on 8153; missing names are unknown kind |
| `F14-8153-listing-forms` | c2scope adaptation for 8153 listing forms (`vspltisw128`, `rlwimi` order, `lwsync`/`mftb` constants, `s0` symbol note, `lea` frame constant) |
| `F15-symbol-truncation` | trace symbols cut at 79 characters match a printed symbol with that prefix |
| `F16-mismatch-reasons` | node/instruction matching names opcode, registers, immediate, displacement, symbol, condition, memory-operand and operand mismatch reasons |
| `F17-scoring-accounting` | scoring separates correct, wrong and abstention; an original that is not a plain permutation abstains (non-abstaining verdicts there are `WRONG`) |
| `F18-scoring-controls` | synthetic controls: neighbours exchanged found, one moved further found, no `WRONG` on ordinary controls |

The corpus counts in `benchmark.txt` / `heldout.txt` / `upstream.txt` are
historical measurements on private inputs. This suite uses synthetic inputs and
does not claim to reproduce those corpus totals; it locks down the decision
rules, reasons, abstentions, negative controls and accounting behind them.

## Opcode table and build-table probes

For in-process cases both modules are configured with the same 6251 opcode
table read from the public file
`tools/c2builds/14.00.6251-xbox360.json`: boundary `0x293`, 251 names, with
c2scope's pseudo-op renames (`0x281 lea`, `0x282 loffs`, `0x285 lau`,
`0x286 lal`, `0x28a lcarry`). `research/aligner.py` normally reads the
git-ignored `alignment/opnames.json`; the harness injects the table into
`PSEUDO`/`NAMES` instead, so no private/untracked file is needed.

`ppcalign` itself loads the table through `tools/c2build.py`. Three subprocess
probes verify that real path without a toolchain:

| `C2_BUILD` | boundary | names | notes |
|---|---:|---:|---|
| `6251` | `0x293` | 251 | `0xda lwz`, `0x282 loffs`, `0x285 lau`, `0x286 lal`, `0x28a lcarry` |
| `xbox360` (15.00.8153) | `0x295` | 245 | `0xd6 lwz`, `0x282 lea`, `0x283 loffs`, `0x284 blr`, `0x286 lau`, `0x287 lal`, `0x28c lcarry` |
| `14.00` (non-Xbox default) | `0x293` | 0 | no names: numeric nodes are `unknown kind` and abstain |

## Report format (`report.json` / `--json`)

The report is canonical JSON (`sort_keys=True`, `indent=2`, ASCII, trailing
newline) with no timestamps, absolute paths, randomness or hash-seed
dependence. Running again with a different `PYTHONHASHSEED` produces identical
bytes; `test_cli_json_report_matches_baseline_and_is_deterministic` checks
this against the checked-in `report.json`.

Top-level keys:

* `schema_version` (`1`), `suite`, `deterministic` (`true`), `exit_code`;
* `opcode_table`: injected table source, `pseudo`, `names`;
* `implementations`: `[{id, path}]` in canonical order;
* `summary`: keyed by implementation id with:
  * `cases`, `passed`, `regressions`;
  * `placement`: `total`, `correct`, `wrong`, `abstain`,
    `wrong_expected_known`, `wrong_unexpected`, `accuracy`
    (`correct / (correct + wrong)`), `abstention_rate`;
  * `order`: `total`, `same_correct`, `reordered_correct`, `abstain`, `wrong`,
    `accuracy` (`(same_correct + reordered_correct) / (same_correct +
    reordered_correct + wrong)`), `abstention_rate`;
  * `by_category`: the same placement/order counts and case pass counts per
    category;
  * `place_reason_codes` and `order_reason_codes`: histograms of structured
    reason codes (see below);
* `totals`: case count, implementation count, regression count;
* `findings`: `{id: {description, cases, covered}}`;
* `build_table_probes`: `[{build, expected, actual, passed}]`;
* `scoring_controls`: `{total, passed, failed, failed_ids, checks}` with
  `{id, description, passed, detail}` per check (see "Scoring-oracle
  controls" above);
* `regressions`: `[{implementation, case, reasons}]` (empty on success; failed
  scoring controls use implementation `ppcalign-bench`);
* `cases`: catalog order, each with `id`, `title`, `category`, `findings`,
  `port_hint`, `expected` per implementation, and `results` per implementation.

Per-implementation `results` for a case:

```json
{
  "id": "abstain_dependence_reversed",
  "passed": true,
  "regression": false,
  "regression_reasons": [],
  "reason": "r0: place correct, order abstain (the original order would break a data dependence)",
  "known_wrong_expected": 0,
  "unexpected_wrong": 0,
  "regions": [
    {
      "index": 0,
      "placement": {
        "outcome": "correct",
        "reason_code": "PLACED_UNIQUE",
        "stage": "place",
        "lines": {"1": 0, "3": 1},
        "how": "unique",
        "why": null,
        "matches_expectation": true,
        "expected": {"lines": {"1": 0, "3": 1}, "how": "unique", "why": null}
      },
      "order": {
        "outcome": "abstain",
        "reason_code": "DEPENDENCE_REVERSED",
        "stage": "compare",
        "status": "abstain",
        "why": "the original order would break a data dependence",
        "lines": [0, 1],
        "wanted": null,
        "pairs": null,
        "matches_expectation": true,
        "expected": {"status": "abstain", "why": "...", "lines": [0, 1], "wanted": null, "pairs": null}
      },
      "node_kinds": {"1": "code", "2": "codeless", "3": "code"}
    }
  ]
}
```

JSON object keys in `lines` are strings because JSON object keys are strings;
lexes and indices are integers. `nearest_window` is present for unplaced
regions that reached matching: it is the earliest code window with the fewest
mismatching nodes, with one `mismatch()` reason per code node in issue order
(`null` = that node matched at that position). It is a diagnostic for future
C++ integration; it does not participate in pass/fail.

### Reason codes and stages for C++ integration

`placement.outcome` and `order.outcome` are the accounting classes:
`correct` / `wrong` / `abstain` for placement; `same_correct` /
`reordered_correct` / `abstain` / `wrong` for order. The actual `Place` and
`Verdict` fields are also copied verbatim so a port can compare data, not only
labels.

| stage | reason codes | C++ matching rule to preserve |
|---|---|---|
| `classify` | `UNKNOWN_NODE_KIND`, `FEWER_THAN_TWO_INSTRUCTIONS` | classify `op >= PSEUDO` (or `opNNN` text past boundary) as code-less; numeric op known to table needs non-empty text; text-only node with no text is unknown; drop code-less nodes from the matched sequence and abstain if fewer than two remain |
| `place-precheck` | `ISSUE_ORDER_NOT_NODE_LIST` | issue order must be a permutation of the node lex set (same size, no missing/extra/repeated lex) |
| `match` | `FITS_NOWHERE` | compare opcode name, registers in exact operand order, displacement, immediates, symbol (including 79-char prefix rule), branch condition, mftb/lwsync constants, special operand orders per instruction class |
| `place` | `AMBIGUOUS_TWO_PLACES`, `AMBIGUOUS_THREE_OR_MORE_PLACES`, `MOST_TRACE_DOES_NOT_FIT`, `TRACE_ORDER_CONFLICT`, `PLACED_UNIQUE`, `PLACED_BY_TRACE_ORDER` | collect every full-sequence window; if more regions fit nowhere than fit, abstain fitting regions as most-of-trace; forward sweep keeps starts after previous region end (using earliest candidate), backward sweep keeps ends before next region start (using latest candidate); a region with exactly one remaining window is placed (`order` if it originally had more than one, else `unique`) |
| `compare-precheck` | `WORD_COUNT_MISMATCH`, `NOT_PLACED__*` | reject different word counts; reject unplaced regions with `not placed: <why>` before inspecting words |
| `compare` | `SAME_ORDER`, `REORDERED`, `NOT_A_PERMUTATION`, `REPEATED_WORD`, `UNMOVED_RELOC_OTHER_TARGET`, `MOVED_RELOC_UNCHECKABLE`, `MOVED_RELOC_OTHER_TARGET`, `DEPENDENCE_REVERSED` | mask relocated bits (`0x06 -> 0xFC000003`, `0x07 -> 0xFFFF0003`, `0x02 -> 0`, others `0xFFFF0000`); only changed words inside the placed region matter; every changed word must map to exactly one original word, no duplicate destinations and no equal twin elsewhere in the region; moved relocated words need checked targets (`bl`: `base+4*at+LI == symbol address`; REFHI/REFLO only with zero placeholder addend); c2scope additionally abstains an unmoved relocated word whose original word resolves elsewhere; final wanted order is by destination position with code-less nodes kept in their traced slot; reject if any reversed pair would reverse an edge with `type & 1` |

Machine-readable `reason_code` values are stable identifiers; human `why`
strings are copied from the implementation and checked exactly by the
expectations. A C++ port should key behavior on `reason_code` / `stage` and
structured fields (`lines`, `wanted`, `pairs`), not on prose.

## Adding or changing a case

1. Add an encoder/listing/trace fixture in `fixtures.py` (`make_cases()`), with
   explicit `Expect` entries for both implementations (or `overrides` for an
   intentional variant) and a `port_hint`.
2. Reference at least one `FINDINGS` id or add a new finding description.
3. Preview the actual result:
   `uv run --no-sync python -B research/6251/regression/run_regression.py --case YOUR_ID --json -`.
4. Regenerate the baseline report:
   `uv run --no-sync python -B research/6251/regression/run_regression.py --json research/6251/regression/report.json`.
5. Re-run the unit tests above.

Do not adjust an expectation merely to make a new implementation pass: a
changed `Place` or `Verdict` field is a behavior regression until reviewed.
