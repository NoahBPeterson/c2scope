import importlib.util
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import addrwhy


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AddrwhyAndRsParityTests(unittest.TestCase):
    def test_symkeys_sites_and_levers_asm_vs_fail_cleanly_without_tracebacks(self):
        src = str(ROOT / "tests" / "data" / "addr17" / "unscaled.cpp")
        env = dict(os.environ, C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0", MSVC_REMOTE="0")
        for ver in ("19.16", "19.29"):
            for cmd in ("sites", "levers"):
                with self.subTest(ver=ver, cmd=cmd):
                    p = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "tools" / "symkeys.py"),
                         cmd, "--c2", ver, src, "--func", "f1", "--asm-vs", src, "--", "/O2"],
                        capture_output=True, text=True, env=env, timeout=30,
                    )
                    combined = p.stdout + p.stderr
                    self.assertNotEqual(p.returncode, 0, combined)
                    self.assertNotIn("Traceback", combined)
                    self.assertIn("no ported symkeys", combined)

    def test_addrwhy_capability_helpers(self):
        cases = (
            ("14.00", True, True),
            ("17.00", True, True),
            ("19.16", False, False),
            ("19.29", False, False),
            ("19.38", True, True),          # c2force is ported there since PR #45
        )
        for ver, exp_symkeys, exp_force in cases:
            with self.subTest(ver=ver), mock.patch.dict(os.environ, {"C2_BUILD": ver}):
                self.assertEqual(addrwhy._has_symkeys(), exp_symkeys)
                self.assertEqual(addrwhy._has_force(), exp_force)

    def test_rs_diff_discovery_works_without_rg(self):
        with mock.patch.object(shutil, "which", return_value=None), \
                mock.patch.object(sys, "argv", ["ncolsim_rs_diff.py"]):
            ncol_mod = _load_module("ncolsim_rs_diff_test", ROOT / "tests" / "ncolsim_rs_diff.py")
            exps = ncol_mod.exports()
            self.assertGreaterEqual(len(exps), 25)
            self.assertIn("tests/data/ncol/1938/flags.json.gz", exps)
            self.assertFalse(any("ncol_x86" in p for p in exps))
            self.assertFalse(any("\\" in p for p in exps))


if __name__ == "__main__":
    unittest.main()
