Probe checks kept one file per doc or topic (`<doc>.py`), run by tests/run_tests.py (`probe_modules`) in its own
namespace: use check(), rule_compile(), rule_proc(), rule_trace(), RKEY, BUILD, HERE, tool() directly. Probe
sources go in tests/data/rules/ (the T01 process in docs/c2/rules_xref.md); expectations are dicts keyed by RKEY.
