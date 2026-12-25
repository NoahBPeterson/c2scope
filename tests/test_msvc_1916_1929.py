import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import c2build
import msvc


class Msvc1916And1929Tests(unittest.TestCase):
    def test_aliases_and_cli_names(self):
        for alias in ("19.16", "19.16-x64", "vs2017", "vc15", "vc141", "27054"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.16.27054-x64")
        for alias in ("19.29", "19.29-x64", "vs2019", "vc16", "vc142", "30159"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.29.30159-x64")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2017"}):
            self.assertEqual(c2build.name(), "19.16.27054-x64")
            self.assertEqual(c2build.cli_name(), "19.16")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2019"}):
            self.assertEqual(c2build.name(), "19.29.30159-x64")
            self.assertEqual(c2build.cli_name(), "19.29")

    def test_all_build_tables_pass_check_names(self):
        builds = sorted(f[:-5] for f in os.listdir(ROOT / "tools" / "c2builds") if f.endswith(".json"))
        self.assertIn("17.00.61030-x64", builds)
        self.assertIn("19.16.27054-x64", builds)
        self.assertIn("19.29.30159-x64", builds)
        for b in builds:
            missing, stale = c2build.check_names(b, full=False)
            self.assertEqual(missing, {}, f"{b} missing hooked functions: {missing}")
            self.assertEqual(stale, [], f"{b} stale absent_functions: {stale}")

    def test_build_tables_schema_and_live_verified_offsets(self):
        expected = {
            "19.16.27054-x64": dict(
                cave="568d80", iat="6ba088", tlsidx="105aab78", curfunctls="e408",
                opcount="6a5", labtup="38", ehop="75a", ulabop="780",
                nregs=634, fcc="634", cfname=None,
            ),
            "19.29.30159-x64": dict(
                cave="61dd40", iat="767130", tlsidx="10630714", curfunctls="e1e4",
                opcount="705", labtup="2a", ehop="7d1", ulabop="7f7",
                nregs=642, fcc="642", cfname="c",
            ),
        }
        static_ncol = (
            "NColProcessCandidate",
            "NColProcessCandidateRegion",
            "NColBestCoverage",
            "NColDeterminePhysregAvail",
            "NColRewriteCandidate",
            "NColSpillAllocatedReg",
            "NColSubsumption",
            "NColBuildInfo",
        )
        for ver, exp in expected.items():
            with open(ROOT / "tools" / "c2builds" / f"{ver}.json", encoding="utf-8") as f:
                t = json.load(f)
            self.assertTrue(t["partial"])
            self.assertTrue(t["gen17"])
            self.assertEqual(t["arch"], "x64")
            self.assertEqual(t["dll_build"], ["17.00-x86", "14.00"])
            self.assertEqual(t["patch"]["cave_rva"], exp["cave"])
            self.assertEqual(t["patch"]["iat_loadlibrarya"], exp["iat"])
            self.assertEqual(t["patch"]["loadlib"], "w")
            self.assertEqual(t["patch"]["nsec"], 5)
            self.assertEqual(t["patch"]["file_delta"], "c00")

            dll = t["dll"]
            self.assertEqual(dll["tlsidx"], exp["tlsidx"])
            self.assertEqual(dll["curfunctls"], exp["curfunctls"])
            self.assertEqual(dll["opcount"], exp["opcount"])
            self.assertEqual((dll["snum"], dll["sname"], dll["skind"]), ("4", "8", "c"))
            self.assertEqual((dll["ext"], dll["extin"], dll["brcc"]), ("3c", "50", "f"))
            self.assertEqual((dll["casen"], dll["casenx"], dll["labsym"]), ("10", "4", "2c"))
            self.assertEqual((dll["fcoff"], dll["fc64"]), ("24", "1"))
            self.assertEqual(dll["labtup"], exp["labtup"])
            self.assertEqual(dll["ehop"], exp["ehop"])
            self.assertEqual(dll["ulabop"], exp["ulabop"])
            if exp["cfname"] is not None:
                self.assertEqual((dll["cfname"], dll["snstr"], dll["ssrn"]), ("c", "c", "c"))
            for force_flag in ("fqtls", "fwl17", "flim"):
                self.assertNotIn(force_flag, dll)

            # Unported 17.00 deep hooks / force / probes must stay absent
            for forbidden_hook in ("ncol", "ncol_state", "ncol_pref", "slots", "symkeys", "constfold"):
                self.assertNotIn(forbidden_hook, t["hooks"])
            self.assertNotIn("force", t)
            self.assertNotIn("probes", t)

            # Internal-linkage NCol* helpers must stay in absent_functions, never guessed in functions
            fn_bases = {c2build.base_name(k) for k in t["functions"]}
            absent = set(t["absent_functions"])
            for sym in static_ncol:
                self.assertNotIn(sym, fn_bases)
                self.assertIn(sym, absent)
            self.assertIn("NColor", fn_bases)
            self.assertIn("NColMdPerFuncInit", fn_bases)

            # AVX-512 expanded register table checks
            rn = t["regnames"]
            self.assertEqual(len(rn), exp["nregs"])
            self.assertEqual(rn["1"], "rax")
            self.assertEqual(rn["200"], "xmm0")
            self.assertEqual(rn["584"], "fxmm0s")
            self.assertEqual(rn[exp["fcc"]], "fcc")

    def test_1700_baseline_table_untouched(self):
        with open(ROOT / "tools" / "c2builds" / "17.00.61030-x64.json", encoding="utf-8") as f:
            t17 = json.load(f)
        for key in ("ncol", "ncol_state", "slots", "symkeys", "il_spec", "il_default"):
            self.assertIn(key, t17["hooks"])
        self.assertIn("force", t17)
        self.assertEqual(t17["dll"]["curfunctls"], "dccc")

    def test_c2_toolchain_dir_override_and_modern_vc_resolve(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"C2_TOOLCHAIN_DIR": td, "C2_BUILD": "19.16"}):
                self.assertEqual(c2build.toolchain(), os.path.join(td, "c2-19.16.27054-x64"))
                self.assertEqual(c2build.toolchain(True), os.path.join(td, "c2-19.16.27054-x64-trace"))

            root = Path(td) / "vs2019"
            vdir = root / "VC" / "Tools" / "MSVC" / "14.29.30133"
            (vdir / "bin" / "Hostx86" / "x64").mkdir(parents=True)
            (vdir / "bin" / "Hostx86" / "x64" / "c2.dll").write_bytes(b"")
            (vdir / "include").mkdir(parents=True)
            (vdir / "lib" / "x64").mkdir(parents=True)
            b, inc, lib = c2build._resolve_modern_vc(str(root), "x64")
            self.assertEqual(Path(b), vdir / "bin" / "Hostx86" / "x64")
            self.assertEqual(Path(inc), vdir / "include")
            self.assertEqual(Path(lib), vdir / "lib" / "x64")

    def test_msvc_modern_hostx86_x64_and_win10_sdk_lookup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            v1 = root / "VC" / "Tools" / "MSVC" / "14.16.27023"
            v2 = root / "VC" / "Tools" / "MSVC" / "14.29.30133"
            for v in (v1, v2):
                (v / "bin" / "Hostx86" / "x64").mkdir(parents=True)
                (v / "include").mkdir(parents=True)
                (v / "lib" / "x64").mkdir(parents=True)
            sdk_inc = root / "SDK" / "Include" / "10.0.26100.0"
            for sub in ("ucrt", "shared", "um"):
                (sdk_inc / sub).mkdir(parents=True)
            sdk_lib = root / "SDK" / "Lib" / "10.0.26100.0"
            for sub in ("ucrt", "um"):
                (sdk_lib / sub / "x64").mkdir(parents=True)

            with mock.patch.object(msvc, "TC", root), mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                self.assertEqual(msvc.vc_bin(), v2 / "bin" / "Hostx86" / "x64")
                self.assertEqual(msvc.vc_include(), v2 / "include")
                self.assertEqual(msvc.vc_lib(), v2 / "lib" / "x64")
                self.assertEqual(msvc.sdk_include(), [sdk_inc / "ucrt", sdk_inc / "shared", sdk_inc / "um"])
                self.assertEqual(msvc.sdk_lib(), [sdk_lib / "ucrt" / "x64", sdk_lib / "um" / "x64"])

            # Legacy VC/Bin takes precedence when cl.exe is present there
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "VC" / "Bin" / "cl.exe").write_bytes(b"")
            with mock.patch.object(msvc, "TC", root):
                self.assertEqual(msvc.vc_bin(), root / "VC" / "Bin")

    def test_unported_tool_guards_fail_cleanly_without_tracebacks(self):
        dummy_src = str(ROOT / "tests" / "data" / "loadcse.cpp")
        env = dict(os.environ, C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0", MSVC_REMOTE="0")
        cases = [
            ("c2ncol.py", ["--func", "f", dummy_src], "ncolor.obj"),
            ("c2sched17.py", ["--func", "f", dummy_src], "not ported"),
            ("c2merges.py", ["--func", "f", dummy_src], "not ported"),
            ("c2slots.py", ["--func", "f", dummy_src], "not ported"),
            ("c2force.py", ["--func", "f", "--force", "reg:a=rbx", dummy_src], "no ported force"),
            ("symkeys.py", ["keys", "--func", "f", dummy_src], "no ported symkeys"),
            ("c2trace.py", ["regs", "--func", "f", dummy_src], "NColor"),
            ("c2trace.py", ["scratch", "--func", "f", dummy_src], "NColor"),
        ]
        for ver in ("19.16", "19.29"):
            for script, args, needle in cases:
                with self.subTest(ver=ver, script=script, arg=args[0]):
                    p = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "tools" / script), "--c2", ver] + args,
                        capture_output=True, text=True, env=env, timeout=30,
                    )
                    combined = p.stdout + p.stderr
                    self.assertNotEqual(p.returncode, 0, combined)
                    self.assertNotIn("Traceback", combined)
                    self.assertIn(needle, combined)

    def test_c2ltcg_sanitizes_question_mark_on_windows(self):
        src = (ROOT / "tools" / "c2ltcg.py").read_text(encoding="utf-8")
        self.assertIn('os.name == "nt"', src)
        self.assertIn(r'r"[^\w@$.-]"', src)


if __name__ == "__main__":
    unittest.main()
