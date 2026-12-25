"""Regression tests for isolated-mode (`python -I`) sibling imports and capstone-free neartriage.

`python -I` omits the script's directory from `sys.path`, so importing sibling
modules like `seqmatch` before `sys.path.insert(0, os.path.dirname(...))` fails
with `ModuleNotFoundError: No module named 'seqmatch'`.
"""
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")

CLI_TOOLS_USING_SEQMATCH = [
    "addrwhy.py",
    "c2force.py",
    "c2ladder17.py",
    "effectmine.py",
    "lbench.py",
    "lift.py",
    "liftkey.py",
    "nearmiss.py",
    "neartriage.py",
    "opsites.py",
    "passwalk.py",
    "peepsim.py",
    "realize.py",
    "regmap.py",
    "rwsweep.py",
    "tsweep.py",
    "w8_stats.py",
    "x87round.py",
]


class IsolatedImportTests(unittest.TestCase):
    def test_no_cli_tool_imports_seqmatch_before_sys_path_insert(self):
        offenders = []
        for dirpath, _, filenames in os.walk(TOOLS):
            for fn in sorted(filenames):
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(dirpath, fn)
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                if "if __name__" not in txt:
                    continue
                lines = txt.splitlines()
                seq_line = sys_line = None
                for idx, ln in enumerate(lines, 1):
                    if sys_line is None and "sys.path.insert(" in ln:
                        sys_line = idx
                    if seq_line is None and re.search(
                        r"^\s*(?:import\b.*\bseqmatch\b|from\s+seqmatch\b)", ln
                    ):
                        seq_line = idx
                if seq_line is not None and (sys_line is None or seq_line < sys_line):
                    offenders.append((os.path.relpath(path, ROOT), seq_line, sys_line))
        self.assertEqual(offenders, [], f"seqmatch imported before sys.path.insert: {offenders}")

    def test_isolated_help_succeeds_for_seqmatch_cli_tools(self):
        env = dict(os.environ)
        env["C2SCOPE_NO_UPDATE_CHECK"] = "1"
        for name in CLI_TOOLS_USING_SEQMATCH:
            path = os.path.join(TOOLS, name)
            with self.subTest(tool=name):
                res = subprocess.run(
                    [sys.executable, "-I", path, "--help"],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                )
                self.assertNotIn(
                    "No module named 'seqmatch'",
                    res.stderr,
                    f"{name} failed under -I: {res.stderr}",
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{name} --help failed (rc={res.returncode}): {res.stderr[-400:]}",
                )

    def test_neartriage_imports_and_runs_without_capstone(self):
        code = (
            "import sys\n"
            "sys.modules['capstone'] = None\n"
            f"sys.path.insert(0, {TOOLS!r})\n"
            "import c2build; c2build.no_trace()\n"
            "import neartriage, tsweep\n"
            "o = tsweep.Instrs([('mov', 'eax, 1'), ('ret', '')])\n"
            "o.addrs = [0x1000, 0x1005]\n"
            "d = tsweep.Instrs([('mov', 'ecx, 1'), ('ret', '')])\n"
            "d.addrs = [0x1000, 0x1005]\n"
            "res = neartriage.triage(o, d)\n"
            "assert res and res.get('class'), res\n"
            "print('OK', res.get('class'))\n"
        )
        env = dict(os.environ)
        env["C2SCOPE_NO_UPDATE_CHECK"] = "1"
        res = subprocess.run(
            [sys.executable, "-I", "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"neartriage without capstone failed: {res.stderr}")
        self.assertIn("OK ", res.stdout)


if __name__ == "__main__":
    unittest.main()
