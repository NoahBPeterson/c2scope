# Xbox 360 compiler experiments

These scripts document local experiments with the 6251 compiler. They are separate from the production matching workflow. The [aggregate results](summary.json) contain no game code. The [synthetic regression suite](../regression/README.md) runs without these local inputs.

## Findings

* In 40 held-out near matches, 81 of 151 regions where the benchmark declined to report an order differed only in registers. Another 15 combined order and register changes. These counts describe this sample only.
* On the same 22 genuine near matches, the revised generator reduced failed compilations from 69 of 891 to 2 of 631. Six functions had no candidates, up from three. Neither run improved a function. The remaining failures involved a generated local name collision and a reference to a bitfield.
* In 200 already matching functions, 198 of 1,724 single edits broke the match. Mirroring a comparison did so 65 times in 113 trials. Inverting a conditional did so 31 times in 37 trials. The classifier missed 74 comparison swaps, sometimes accompanied by mirrored branches.
* Search restored four of six pilot mismatches before adapting the catalogue, then six of six after adding an inverse. All 30 self-generated cases had an inverse available and were recovered. These are positive controls. On the 22 genuine cases, both search budgets left 138 differing words. Only one of 979 edits aimed at register allocation changed the output.

## Local setup and limitations

Copy the desired scripts into a disposable workspace outside version control. The original harnesses assume Windows, Python, local compiler copies and a matching project checkout. Set LSC4_ROOT to a workspace containing repos/large-steal-car-4-cpp, repos/c2scope, c2-research and game-files/image.bin. Use the [C++ diagnostics branch](https://github.com/alliebyte/large-steal-car-4-cpp/tree/ppc-match-diagnostics) for tools/ppc_diagnostics. Supply your own authorized inputs. Generated logs and raw JSON may contain source fragments, symbols and local paths. Keep them private.

* sprint-abstentions requires Capstone and local trace directories, the sample decoder and inventory. sprint-realize uses a configured c2scope copy in its directory and local register attribution records.
* sprint3-perturb requires tree-sitter, tree-sitter-cpp, XDK_INC, GTA4_IMAGE and a disposable compiler copy under toolchain/win32. Run python perturb.py run --set pilot --funcs 8 --seed 11 --cap 3, then python summarize.py results/pilot_raw.json. The checker can update the compiler copy's manifest.
* sprint3-recovery uses a sibling c2scope directory inside the recovery folder with the 6251 toolchain configured. Run python search.py --help after setup. The batch drivers additionally expect the original local case manifests and prior run directories. Clear the disposable cache when changing toolchains or headers.

The shared scripts have been adapted to remove workstation paths. The published layout was syntax checked. Full compiler runs used the original local layout. No game image, source corpus, compiler, private traces or answer keys are distributed. The experiments checked compiler output and did not execute the generated programs. Syntactic filters cannot prove C++ equivalence. Review candidate edits manually and verify them with the project checker.
