import json
import os
import re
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
        for alias in ("19.38", "19.38-x64", "33145"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.38.33145-x64")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2017"}):
            self.assertEqual(c2build.name(), "19.16.27054-x64")
            self.assertEqual(c2build.cli_name(), "19.16")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2019"}):
            self.assertEqual(c2build.name(), "19.29.30159-x64")
            self.assertEqual(c2build.cli_name(), "19.29")
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            self.assertEqual(c2build.name(), "19.38.33145-x64")
            self.assertEqual(c2build.cli_name(), "19.38")

    def test_all_build_tables_pass_check_names(self):
        builds = sorted(f[:-5] for f in os.listdir(ROOT / "tools" / "c2builds") if f.endswith(".json"))
        self.assertIn("17.00.61030-x64", builds)
        self.assertIn("19.16.27054-x64", builds)
        self.assertIn("19.29.30159-x64", builds)
        self.assertIn("19.38.33145-x64", builds)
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

            # Unported 17.00 deep hooks / force / probes must stay absent (19.29 has ncol and slots ported)
            forbidden = ("symkeys", "constfold") if ver.startswith("19.29") else \
                ("ncol", "ncol_state", "ncol_pref", "slots", "symkeys", "constfold")
            for forbidden_hook in forbidden:
                self.assertNotIn(forbidden_hook, t["hooks"])
            if ver.startswith("19.29"):
                for req in ("ncol", "ncol_state", "ncol_fn", "ncol_pref", "regs_cand", "slots"):
                    self.assertIn(req, t["hooks"])
                self.assertEqual(len(t["hooks"]["slots"]), 20)
                self.assertIsNone(t["hooks"]["slots"][14])
                self.assertEqual(t["slots"]["sort"], "stdsort")
                self.assertTrue(t["slots"]["size_over_80"])
                self.assertEqual(t["ncol"]["reg_norm"], "byname")
                self.assertTrue(t["ncol"]["translate_func_flags"])
            self.assertNotIn("force", t)
            self.assertNotIn("probes", t)

            # Internal NCol* helpers from public PDB module streams (S_LPROC32/S_GPROC32)
            fn_bases = {c2build.base_name(k) for k in t["functions"]}
            absent = set(t["absent_functions"])
            for sym in static_ncol:
                self.assertIn(sym, fn_bases)
                self.assertNotIn(sym, absent)
            self.assertIn("NColor", fn_bases)
            self.assertIn("NColMdPerFuncInit", fn_bases)

            # AVX-512 expanded register table checks
            rn = t["regnames"]
            self.assertEqual(len(rn), exp["nregs"])
            self.assertEqual(rn["1"], "rax")
            self.assertEqual(rn["200"], "xmm0")
            self.assertEqual(rn["584"], "fxmm0s")
            self.assertEqual(rn[exp["fcc"]], "fcc")

    def test_1938_table(self):
        with open(ROOT / "tools" / "c2builds" / "19.38.33145-x64.json", encoding="utf-8") as f:
            t = json.load(f)
        self.assertTrue(t["partial"])
        self.assertTrue(t["gen17"])
        self.assertEqual(t["arch"], "x64")
        self.assertEqual(t["dll_build"], ["17.00-x86", "14.00"])
        self.assertEqual(t["patch"]["cave_rva"], "6eb660")
        self.assertEqual(t["patch"]["iat_loadlibrarya"], "a770dc")
        self.assertEqual(t["patch"]["loadlib"], "w")
        self.assertEqual(t["patch"]["nsec"], 5)
        dll = t["dll"]
        self.assertEqual(dll["tlsidx"], "106efa48")
        self.assertEqual(dll["curfunctls"], "d3f0")
        self.assertEqual(dll["opcount"], "7a5")
        # tuples and leaves have no leading vtable word (19.29 values minus 4), and an
        # ICONST's value is its first payload word (+0x20), not the second (+0x24)
        self.assertEqual((dll["lnext"], dll["lop"], dll["lkind"], dll["lflg"]), ("0", "4", "8", "9"))
        self.assertEqual((dll["lsrc"], dll["ldst"], dll["ltyw"]), ("2c", "30", "c"))
        self.assertEqual((dll["lpay"], dll["licon"]), ("20", "20"))
        self.assertEqual((dll["mem"], dll["lmd"], dll["lmb"], dll["lmi"], dll["lms"]), ("20", "34", "2c", "30", "18"))
        self.assertEqual((dll["blk"], dll["lline"], dll["len"]), ("24", "1c", "20"))
        self.assertEqual(dll["ilpas_off"], "24")  # memory leaf PAS index sits in lpay2 (+0x24)
        self.assertEqual((dll["ext"], dll["brcc"], dll["fcoff"], dll["fc64"]), ("38", "b", "20", "1"))
        self.assertEqual((dll["casen"], dll["casenx"]), ("c", "0"))  # case node: low/high/label at +0xc, next at +0
        self.assertEqual(dll["labsym"], "28")  # LABEL tuple -> its SSR (19.29's +0x2c shifted -4)
        self.assertEqual((dll["fename"], dll["qcc"]), ("1", "b"))  # plain CODEADDR labels/names; OPQUESTION cc at +0xb
        self.assertEqual((dll["ehop"], dll["ulabop"]), ("881", "8a7"))
        self.assertEqual(t["hooks"]["il_xspec"], t["hooks"]["il_spec"][:-1] + "%+")  # c2trace il: extended c2il dump
        self.assertEqual((dll["snum"], dll["sname"], dll["skind"]), ("4", "8", "c"))
        self.assertEqual((dll["cfname"], dll["snstr"], dll["ssrn"]), ("c", "c", "c"))
        for required_hook in ("ncol", "ncol_state", "ncol_fn", "ncol_pref", "regs_cand", "symkeys", "slots"):
            self.assertIn(required_hook, t["hooks"])
        for forbidden_hook in ("constfold",):
            self.assertNotIn(forbidden_hook, t["hooks"])
        self.assertEqual(t["slots"]["sbv"], {"bits": 64, "next": 0, "words": 4})
        self.assertEqual(t["slots"]["symsize"], 96)
        self.assertEqual(t["slots"]["pushed_scale"], 8)
        self.assertIn("force", t)
        for fk in ("onethread", "reg", "order", "sched", "swap", "speed"):
            self.assertIn(fk, t["force"])
        self.assertNotIn("probes", t)
        # internal NCol* helpers from the PDB module streams (S_LPROC32): in the table by name
        for fn in ("NColProcessCandidate", "NColProcessCandidateRegion", "NColBestCoverage",
                   "NColDeterminePhysregAvail", "NColSpillAllocatedReg", "NColRewriteCandidate"):
            self.assertIn("@" + fn + "@4", t["functions"], fn)
            self.assertNotIn(fn, t["absent_functions"])
        self.assertEqual(t["opnames"].get("80e"), "OPONERROR")
        self.assertEqual(t["opnames"].get("810"), "OPLEAVE")
        # the TileAllocator probes used while porting are not hooks of the port
        for probe in ("@TA_Allocate", "@TA_Color", "@TA_GetReg"):
            self.assertNotIn(probe, t["functions"])
        rn = t["regnames"]
        self.assertEqual(len(rn), 450)
        self.assertEqual(rn["1"], "rax")
        self.assertEqual(rn["200"], "xmm0")
        self.assertEqual(rn["436"], "mxcsr")
        self.assertEqual(rn["439"], "cc")
        self.assertEqual(rn["450"], "fcc")
        self.assertTrue((ROOT / "docs" / "c2" / "port-1938.md").exists())

    def test_1938_il_dump_spec_and_plain_codeaddr(self):
        """19.38 c2trace il uses il_xspec (extended %+), while il_spec stays plain for the tools; the plain dump's
        CODEADDR leaves resolve labels as L<tuple> and callee names at ssrn (fename), and OPQUESTION reads cc at qcc."""
        import contextlib, io
        import c2il
        t = json.loads((ROOT / "tools" / "c2builds" / "19.38.33145-x64.json").read_text(encoding="utf-8"))
        self.assertEqual(t["hooks"]["il_xspec"], t["hooks"]["il_spec"][:-1] + "%+")
        self.assertTrue(t["hooks"]["il_spec"].endswith("%"))
        self.assertFalse(t["hooks"]["il_spec"].endswith("%+"))
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            self.assertEqual(c2il.cli_spec(), t["hooks"]["il_xspec"])
        for ver, fn in (("17.00", "17.00.61030-x64"), ("19.29", "19.29.30159-x64")):
            tt = json.loads((ROOT / "tools" / "c2builds" / (fn + ".json")).read_text(encoding="utf-8"))
            with mock.patch.dict(os.environ, {"C2_BUILD": ver}):
                self.assertEqual(c2il.cli_spec(), tt["hooks"]["il_spec"])
                self.assertFalse(c2il.cli_spec().endswith("%+"))
        with mock.patch.dict(os.environ, {"C2_BUILD": "14.00"}):
            self.assertTrue(c2il.cli_spec().endswith("%+"))

        src_path = str(ROOT / "tests" / "data" / "ncol" / "c1.c")
        log = ('E 0 0 0 0 0 0 0 0 0 0 0 | "f"\n'
               'T B 10\n'
               'T I 20 OPBRANCH 3 0 | <- L11:1008 t1:9000 -> ; cc=le s0=L11\n'
               'T L 11\n')
        seen = []

        def fake_run(src, hooks, cl, keep=None, func=None):
            seen.append(hooks)
            return None, [{"name": "@dop2_PreLowerGlobalOpts@4"}], 0, "", log

        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}), \
                mock.patch.object(c2il.c2trace, "run_trace", fake_run):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = c2il.main(["--func", "f", "--at", "@dop2_PreLowerGlobalOpts@4", src_path, "--", "/O2"])
            self.assertEqual(rc, 0)
            self.assertTrue(seen[-1][0].endswith("%+"))
            self.assertIn("s0=L11", buf.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                c2il.main(["--plain", "--func", "f", "--at", "@dop2_PreLowerGlobalOpts@4", src_path, "--", "/O2"])
            self.assertTrue(seen[-1][0].endswith("%"))
            self.assertFalse(seen[-1][0].endswith("%+"))

        source = (ROOT / "tools" / "c2trace_dll.c").read_text(encoding="utf-8")
        self.assertIn('if (t && kindof(t) == 27) { out("L%x", t); return 1; }', source)
        self.assertIn("BYTE q = LQCC >= 0 ? rb(t + LQCC) & 0xf : rb(t + LEXT);", source)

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
            ("c2sched_x64.py", ["--func", "f", dummy_src], "not ported"),
            ("c2merges.py", ["--func", "f", dummy_src], "not ported"),
            ("c2slots.py", ["--func", "f", dummy_src], "not ported"),
            ("c2force.py", ["--func", "f", "--force", "reg:a=rbx", dummy_src], "no ported force"),
            ("symkeys.py", ["keys", "--func", "f", dummy_src], "no ported symkeys"),
            ("c2trace.py", ["regs", "--func", "f", dummy_src], "NColor"),
            ("c2trace.py", ["scratch", "--func", "f", dummy_src], "NColor"),
            ("roundtrip.py", [dummy_src], "lift2il64.py"),
        ]
        for ver in ("19.16", "19.29", "19.38"):
            for script, args, needle in cases:
                if ver == "19.38" and script in ("c2ncol.py", "c2sched_x64.py", "symkeys.py", "c2slots.py", "c2merges.py", "c2force.py"):
                    continue  # c2ncol, c2sched_x64, symkeys, c2slots c2merges and c2force's core are ported on 19.38
                if ver == "19.29" and script in ("c2slots.py", "c2ncol.py", "c2sched_x64.py"):
                    continue  # c2slots, c2ncol and c2sched_x64 are ported on 19.29
                if ver == "19.29" and script == "c2trace.py" and args[0] in ("regs", "scratch"):
                    continue  # NColor hooks exist on 19.29 now
                with self.subTest(ver=ver, script=script, arg=args[0]):
                    p = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "tools" / script), "--c2", ver] + args,
                        capture_output=True, text=True, env=env, timeout=30,
                    )
                    combined = p.stdout + p.stderr
                    self.assertNotEqual(p.returncode, 0, combined)
                    self.assertNotIn("Traceback", combined)
                    self.assertIn(needle, combined)

    def test_c2slots_1938_sbv_and_frame(self):
        import c2slots
        # 19.38 SparseBitVectorBase nodes are {+0 next, +4 base, +8 lo, +0xc hi}
        bits, trunc = c2slots.lod_bits([[0x1000, 0, 0x5, 0x1], [0, 64, 0x2, 0]],
                                       {"bits": 64, "next": 0, "words": 4})
        self.assertEqual(bits, {0, 2, 32, 65})
        self.assertFalse(trunc)

    def test_c2merges_1938_build_entry(self):
        import c2merges
        b = c2merges.BUILDS.get("19.38.33145-x64")
        self.assertIsNotNone(b)
        for k in ("late", "once", "trytail", "dotail", "walk", "size", "match", "ftail", "cross",
                  "tryhead", "dohead", "jcchead"):
            self.assertIn(k, b)
        self.assertEqual(b["walk"], "101c1948=ebp>-8,esi,edi,ebp>-0x34,ebp>-0x38")
        self.assertEqual(b["size"], "101c1b9d=edx,eax")

    def test_ncolsim_trace_hooks_1938_use_build_probes(self):
        import ncolsim, c2ncol
        cfg = json.loads((ROOT / "tools" / "c2builds" / "19.38.33145-x64.json").read_text(encoding="utf-8"))["ncol"]
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("C2TRACE_ILRAW", None)
                hk = ncolsim.trace_hooks()
                self.assertEqual(os.environ.get("C2TRACE_ILRAW"), str(cfg["ilraw"]))
            self.assertNotIn(c2ncol.PRE_HOOK, hk)
            self.assertIn(cfg["pre_hook"], hk)
            self.assertIn(cfg["regset_hook"], hk)
            self.assertIn(cfg["perfunc_hook"], hk)
            self.assertIn(str(cfg["block_dwords"] * c2ncol.NBLK), hk[c2ncol.STATE])

    def test_ncolsim_1938_priorities_switches_and_xmm_fixtures(self):
        import contextlib, io, ncolsim as N
        d = ROOT / "tests" / "data" / "ncol" / "1938"
        saved = N.WALK
        try:
            N.WALK = N.WALK_FULL
            def lines(fns, fn, *args):
                b = io.StringIO()
                with contextlib.redirect_stdout(b):
                    fn(fns, *args)
                return [ln.split(":")[1].split("single")[0].strip()
                        for ln in b.getvalue().splitlines() if " of " in ln]
            # sum.c: t471/t500/... change ranges/apps during allocation (prio_input keeps the prioritization-time list)
            sf = N.load([str(d / "sum.json.gz")])
            self.assertTrue(sf[0]["c2"].startswith("19.38"))
            prio = sum(N.prio(c, sf[0]["state"]) == (c["prio"] - (1 << 32) if c["prio"] & 0x80000000 else c["prio"])
                       for c in sf[0]["cands"])
            self.assertEqual(prio, 33)
            self.assertEqual(lines(sf, N.cmd_replay, 0), ["20 of 20", "7 of 7"])
            self.assertEqual(lines(sf, N.cmd_sim, 0), ["27 of 27"])
            # flags.cpp: 19.38's scalar movsd copies are ties/preferences; the IL model reaches 100%
            ff = N.load([str(d / "flags.json.gz")])
            self.assertEqual(lines(ff, N.cmd_replay, 0), ["70 of 70", "4 of 4"])
            self.assertEqual(lines(ff, N.cmd_sim, 0), ["74 of 74"])
            self.assertEqual(lines(ff, N.cmd_ilfull, 0, N.IL_USE + N.IL_MODEL + N.IL_READ + N.IL_FOLD + N.IL_SIM),
                             ["70 of 70", "4 of 4", "74 of 74"])
            # vm.c: 19.38 LABEL word 9 is an offset (not 17.00's boolean case flag); switches fall back to the
            # branch-unnamed case labels, and the BestCoverage clusters pick as traced
            vf = N.load([str(d / "vm.json.gz")])
            self.assertEqual(lines(vf, N.cmd_replay, 0), ["59 of 59"])
            self.assertEqual(lines(vf, N.cmd_sim, 0), ["59 of 59"])
            self.assertEqual(lines(vf, N.cmd_ilfull, 0, N.IL_USE + N.IL_MODEL + N.IL_READ + N.IL_FOLD + N.IL_SIM),
                             ["59 of 59", "59 of 59"])
        finally:
            N.WALK = saved

    def test_c2ltcg_sanitizes_question_mark_on_windows(self):
        src = (ROOT / "tools" / "c2ltcg.py").read_text(encoding="utf-8")
        self.assertIn('os.name == "nt"', src)
        self.assertIn(r'r"[^\w@$.-]"', src)

    def test_neartriage_avx2_and_partial_x64_hints(self):
        import neartriage
        self.assertEqual(neartriage.fam("ymm7"), "ymm7")
        self.assertEqual(neartriage.width("ymm7"), "ym")
        self.assertEqual(neartriage.width("xmm7"), "xm")
        for mn in ("vaddps", "vmulss", "vminss", "vmaxsd", "minsd", "maxsd"):
            self.assertIn(mn, neartriage.COMMUTATIVE)
        for mn in ("vmovups", "vmovaps", "vmovdqu"):
            self.assertIn(mn, neartriage.LOADS)
        for mn in ("vcomiss", "vucomisd"):
            self.assertIn(mn, neartriage.CMPS)

        ctx = {"src": "s.cpp", "func": "fn", "orig": "o.s", "draft": "d.s", "flags": "/O2"}
        with mock.patch.object(neartriage, "X64", True):
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                h_reg = neartriage.next_step({"class": "registers", "sub": "scratch"}, ctx)
                self.assertIn("--c2 19.29", h_reg)
                self.assertIn("c2ncol.py", h_reg)
                h_ord = neartriage.next_step({"class": "operand-order", "sub": "compare"}, ctx)
                self.assertIn("c2trace.py", h_ord)
                self.assertNotIn("symkeys.py", h_ord)
                h_slot = neartriage.next_step({"class": "slots", "sub": "layout"}, ctx)
                self.assertIn("c2slots.py", h_slot)
                h_io = neartriage.next_step({"class": "issue-order"}, ctx)
                self.assertIn("c2sched_x64.py", h_io)
                self.assertNotIn("not ported", h_io)
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
                h38_io = neartriage.next_step({"class": "issue-order"}, ctx)
                self.assertIn("c2sched_x64.py", h38_io)
                self.assertNotIn("not ported", h38_io)
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.16"}):
                h16_reg = neartriage.next_step({"class": "registers", "sub": "scratch"}, ctx)
                self.assertIn("--c2 19.16", h16_reg)
                self.assertIn("c2trace.py", h16_reg)
                self.assertNotIn("c2ncol.py", h16_reg)
                h16_slot = neartriage.next_step({"class": "slots", "sub": "layout"}, ctx)
                self.assertIn("c2trace.py", h16_slot)
                self.assertNotIn("c2slots.py", h16_slot)
                h16_io = neartriage.next_step({"class": "issue-order"}, ctx)
                self.assertIn("c2trace.py", h16_io)
                self.assertIn("c2sched_x64", h16_io)
                self.assertIn("not ported", h16_io)
            with mock.patch.dict(os.environ, {"C2_BUILD": "17.00"}):
                h17 = neartriage.next_step({"class": "registers", "sub": "scratch"}, ctx)
                self.assertIn("c2ncol.py", h17)

    def test_x64metrics_normalizes_ymm_registers(self):
        import x64metrics
        s = x64metrics.shape(["vfmadd231ps ymm0, ymm1, ymm2", "vmovups ymmword ptr [rsp + 0x20], ymm3"])
        self.assertEqual(s, ["vfmadd231ps R, R, R", "vmovups ymmword ptr [S], R"])

    def test_x64check_falls_back_to_msvc_for_x64_builds(self):
        import x64check
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}, clear=False):
            os.environ.pop("C2_CL64", None)
            with mock.patch.object(msvc, "run", return_value=(0, "ok")) as mrun:
                rc, out = x64check.run_cl(["/c", "/O2", "candidate.cpp"], "/tmp/w")
                self.assertEqual((rc, out), (0, "ok"))
                mrun.assert_called_once()
                tool, args = mrun.call_args[0]
                self.assertEqual(tool, "cl")
                self.assertEqual(args[-1], os.path.join("/tmp/w", "candidate.cpp"))

    def test_ehinfo64_and_xdata_decode_fh3_and_fh4_offline(self):
        import struct, types
        import ehinfo64
        try:
            import xdata
        except ModuleNotFoundError:
            with mock.patch.dict(sys.modules, {"pefile": types.ModuleType("pefile")}):
                import xdata

        # Build a tiny synthetic in-memory PE image buffer containing UNWIND_INFO + FH4 FuncInfo4:
        # 2 unwind states (entry 0 -> -1 with dtor@0x1000 obj=0x20; entry 1 -> 0 with dtor@0x1000 obj=0x38),
        # 1 try block (0..0, catch_high=1) with 2 catches (adj=8 + adj=0x40), and 2 IP2State entries.
        buf = bytearray(0x400)
        # UNWIND_INFO at 0x100: ver=1, flags=3 (EHANDLER|UHANDLER -> byte0=0x19), prolog=0x10, ncodes=1 (ALLOC_SMALL 0x50), fr=0
        buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", buf, 0x108, 0x180, 0x200)  # handler RVA=0x180, FuncInfo4 RVA=0x200
        # FuncInfo4 at 0x200: hdr=0x38 (UnwindMap|TryBlockMap|EHs), um=0x220, tb=0x240, ip=0x280
        buf[0x200] = 0x38
        struct.pack_into("<III", buf, 0x201, 0x220, 0x240, 0x280)
        # UnwindMap4 at 0x220: count=2 (enc 0x04)
        #   entry 0 (pos 1): nxt=(1<<2)|1=5 (enc 0x0a), act=0x100, obj=0x20 (enc 0x40) -> 6 bytes
        #   entry 1 (pos 7): nxt=(6<<2)|1=25 (enc 0x32), act=0x100, obj=0x38 (enc 0x70)
        um = bytearray([0x04, 0x0a]) + struct.pack("<i", 0x100) + bytearray([0x40, 0x32]) + struct.pack("<i", 0x100) + bytearray([0x70])
        buf[0x220:0x220 + len(um)] = um
        # TryBlockMap4 at 0x240: count=1 (enc 0x02), lo=0(0x00), hi=0(0x00), ch=1(0x02), dh=0x260
        tb = bytearray([0x02, 0x00, 0x00, 0x02]) + struct.pack("<I", 0x260)
        buf[0x240:0x240 + len(tb)] = tb
        # HandlerArray at 0x260: count=2 (enc 0x04)
        #   catch 0: hh=0x17 (adj|dt|obj|1 cont), adj=8(0x10), dt=0x300, obj=0x20(0x40), dho=0x150, cont=0x23(0x46)
        #   catch 1: hh=0x11 (adj|1 cont), adj=0x40(0x80? wait: 0x40<<1=0x80 -> 2-byte! 0x40: (0x40<<2)|1 = 0x101 -> 0x01,0x01)
        ha = (bytearray([0x04, 0x17, 0x10]) + struct.pack("<I", 0x300) + bytearray([0x40]) +
              struct.pack("<I", 0x150) + bytearray([0x46, 0x11, 0x01, 0x01]) +
              struct.pack("<I", 0x160) + bytearray([0x46]))
        buf[0x260:0x260 + len(ha)] = ha
        # IP2State4 at 0x280: count=2 (enc 0x04), (+0x10, st=0 -> enc 0x02), (+0x20, st=1 -> enc 0x04)
        buf[0x280:0x285] = bytes([0x04, 0x20, 0x02, 0x40, 0x04])

        # Verify xdata.eh_handler_info detects FH4
        eh = xdata.eh_handler_info(buf, 0x100)
        self.assertEqual(eh, (3, 0x180, 0x200, "FH4"))

        # Verify ehinfo64.eh_info decodes FH4 end-to-end
        class _FakeImg:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x400
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, data):
                self._d = bytes(data)
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
                self._ehinfo_pdata = {self.base + 0x40: (self.base + 0x90, self.base + 0x100)}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n]

        img = _FakeImg(buf)
        info = ehinfo64.eh_info(img, img.base + 0x40)
        self.assertIsNotNone(info)
        self.assertEqual(info["fh"], 4)
        self.assertEqual(info["max_state"], 2)
        self.assertEqual([(s["state"], s["to"], s["action"]) for s in info["states"]],
                         [(0, -1, img.base + 0x100), (1, 0, img.base + 0x100)])
        self.assertEqual(info["states"][0]["cleanup"]["calls"][0]["rcx"], ("frame", 0x20))
        self.assertEqual(info["states"][1]["cleanup"]["calls"][0]["rcx"], ("frame", 0x38))
        self.assertEqual(len(info["tries"]), 1)
        self.assertEqual([(c["adj"], c["obj"], c["handler"]) for c in info["tries"][0]["catches"]],
                         [(8, 0x20, img.base + 0x150), (0x40, 0, img.base + 0x160)])
        self.assertEqual(info["ip2state"], [(img.base + 0x50, 0), (img.base + 0x70, 1)])
        self.assertIn("FH4(hdr=0x38)", ehinfo64.describe(info))

    def test_ncolsim_modern_regname_and_ncolil_helpers(self):
        import ncolil
        import ncolsim

        # 17.00 default regname behavior untouched
        self.assertEqual(ncolsim.regname(1), "rax")
        self.assertEqual(ncolsim.regname(144), "xmm0")
        self.assertEqual(ncolsim.regname(339), "xmm3")
        self.assertEqual(ncolsim.ALIAS.get("zmm7"), "xmm7")

        # 19.16 / 19.29 AVX-512 regname indices
        for ver in ("19.16.27054-x64", "19.29.30159-x64"):
            self.assertEqual(ncolsim.regname(1, build=ver), "rax")
            self.assertEqual(ncolsim.regname(120, build=ver), "xmm0")  # zmm0
            self.assertEqual(ncolsim.regname(152, build=ver), "xmm0")  # ymm0
            self.assertEqual(ncolsim.regname(200, build=ver), "xmm0")  # xmm0
            self.assertEqual(ncolsim.regname(215, build=ver), "xmm15") # xmm15
            self.assertEqual(ncolsim.regname(552, build=ver), "xmm0")  # fxmm0l
            self.assertEqual(ncolsim.regname(584, build=ver), "xmm0")  # fxmm0s
            self.assertEqual(ncolsim.regname(599, build=ver), "xmm15") # fxmm15s

        # Local variable vs register name collision guard
        self.assertFalse(ncolil.reg_matches_type("ax", "5004"))
        self.assertFalse(ncolil.reg_matches_type("bx", "1008"))
        self.assertFalse(ncolil.reg_matches_type("k0", "2008"))
        self.assertFalse(ncolil.reg_matches_type("k0", "2004"))
        self.assertTrue(ncolil.reg_matches_type("ax", "2002"))
        self.assertTrue(ncolil.reg_matches_type("fxmm3s", "5004"))

        # normalize_phys_regs preserves ymmNh / fxmmNs and normalizes zmmN[h] -> ymmN[h]
        norm_lines = ncolil.normalize_phys_regs(
            ["I 10 call 1 0 | ymm6h:e030 zmm7h:e030 fxmm3s=t1:5004 <- zmm0=a:e040"],
            ncolil.canonical_reg_alias(ncolsim._regnames("19.29.30159-x64")),
        )
        self.assertIn("ymm6h:e030", norm_lines[0])
        self.assertIn("ymm7h:e030", norm_lines[0])
        self.assertIn("fxmm3s=t1:5004", norm_lines[0])
        self.assertIn("ymm0=a:e040", norm_lines[0])

        # Raw R/S normalization for 19.16 / 19.29 -> 17.00 layout
        raw_1916 = [
            "I 100 mov 1 0 | k:2008 <- [cur:1008+16]:2008 cur:1008",
            "R 100 7133609c 200 13a 1010c 62008 0 0 0 1 0 0 0 101 102 0",
            "R 102 71336080 0 6aa 10001 62008 0 0 10 0 51243f0 0 0 0 0 0",
            "S 51243f0 62008 b 5167ce4 20804 0 51243f0 5124570 0 0 8 0",
            "R 101 713366b4 103 6ad 10006 62008 0 0 10 0 0 7 0 103 0 10",
            "S 0",
            "R 103 71336080 0 6aa 10001 61008 0 0 30 0 51241b0 0 0 0 0 0",
            "S 51241b0 61008 1 5167c00 20804 0 51241b0 0 0 0 8 0",
        ]
        norm = ncolil.normalize_raw_il(raw_1916, "19.16.27054-x64")
        tups = ncolsim.il_parse(norm)
        self.assertEqual(len(tups), 1)
        t0 = tups[0]
        self.assertEqual(t0["dstk"], [1])
        self.assertEqual(t0["srck"], [6, 1])
        self.assertEqual(t0["dstr"], [0x51243F0])
        self.assertEqual(t0["leafwords"][0][2], 0x4FB)  # OPREG normalized
        self.assertEqual(t0["leafwords"][1][2], 0x4FE)  # OPBASED normalized
        self.assertEqual(t0["leafwords"][2][7] & 0x80, 0x80)  # addr-component bit mapped 0x20 -> 0x80
        self.assertEqual(t0["leafsym"][0][3], 0x20804)  # flags -> x[3]
        self.assertEqual(t0["leafsym"][0][4], 0x51243F0)  # root -> x[4]
        self.assertEqual(t0["leafsym"][0][10], 8)  # size preserved

        # 19.38 raw records have no leading vtable word: normalize puts a 0 back and
        # shifts OPREG (0x7aa) to the 17.00 number (0x4fb)
        raw_1938 = [
            "I 100 mov 1 0 | k:2008 <- [cur:1008+16]:2008 cur:1008",
            "R 100 200 13a 1010c 62008 0 0 0 1 0 0 0 101 102 0",
            "R 102 0 7aa 10001 62008 0 0 10 0 51243f0 0 0 0 0 0",
            "S 51243f0 62008 b 5167ce4 20804 0 51243f0 5124570 0 0 8 0",
        ]
        norm38 = ncolil.normalize_raw_il(raw_1938, "19.38.33145-x64")
        leaf38 = [x for x in norm38 if x.startswith("R 102")][0].split()
        self.assertEqual((leaf38[2], leaf38[4]), ("0", "4fb"))

        # End-to-end offline eval_function parity check on a minimal 19.29 pre/post IL pair
        pre_1929 = [
            "B 10",
            "R 10 0 20 7ea 10019 0 0 0 0 0 0 10 0",
            "I 20 movss 1 1 | ax:5004 <- fxmm0s=t1:5004",
            "R 20 0 30 158 1010c 85004 0 10 0 1 1 0 10",
            "R 21 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 22 0 0 70a 10001 85004 0 0 10 0 a002 0 0",
            "S a002 85004 2 0 3 0 a002 0 0 0 4 0",
            "I 30 addss 2 2 | ax:5004 <- ax:5004 fxmm1s=t2:5004",
            "R 30 0 40 10 1010c 85004 0 20 0 2 2 0 10",
            "R 31 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 32 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 33 0 0 70a 10001 85004 0 0 10 0 a003 0 0",
            "S a003 85004 3 0 3 0 a003 0 0 0 4 0",
            "I 40 movss 3 3 | fxmm0s=t3:5004 <- ax:5004",
            "R 40 0 0 158 1010c 85004 0 30 0 3 3 0 10",
            "R 41 0 0 70a 10001 85004 0 0 10 0 a004 0 0",
            "S a004 85004 4 0 3 0 a004 0 0 0 4 0",
            "R 42 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
        ]
        post_1929 = [ln.replace("ax:5004", "fxmm0s=ax:5004") for ln in pre_1929]
        res = ncolil.eval_function("tiny_float", pre_1929, post_1929, "19.29.30159-x64")
        self.assertEqual((res["int_ok"], res["int_tot"], res["xmm_ok"], res["xmm_tot"]), (0, 0, 1, 1))
        self.assertEqual(res["misses"], [])

        # split_disjoint_webs separates two independent killing defs of root a001
        two_web = [
            "B 10",
            "R 10 0 20 591 10019 0 0 0 0 0 0 10 0",
            "I 20 mov 1 1 | v:1004 <- a:1004",
            "R 20 0 30 13b 1010c 1004 0 10 0 1 1 0 10",
            "R 21 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "R 22 0 0 4fb 10001 1004 0 0 40 0 a002 0 0",
            "S a002 1004 1112 20804 a002 0 0 0 0 2 4 0",
            "I 30 mov 2 2 | out1:1004 <- v:1004",
            "R 30 0 40 13b 1010c 1004 0 20 0 2 2 0 10",
            "R 31 0 0 4fb 10001 1004 0 0 40 0 a003 0 0",
            "S a003 1004 1113 20804 a003 0 0 0 0 3 4 0",
            "R 32 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "I 40 mov 3 3 | v:1004 <- b:1004",
            "R 40 0 50 13b 1010c 1004 0 30 0 3 3 0 10",
            "R 41 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "R 42 0 0 4fb 10001 1004 0 0 40 0 a004 0 0",
            "S a004 1004 1114 20804 a004 0 0 0 0 4 4 0",
            "I 50 mov 4 4 | out2:1004 <- v:1004",
            "R 50 0 0 13b 1010c 1004 0 40 0 4 4 0 10",
            "R 51 0 0 4fb 10001 1004 0 0 40 0 a005 0 0",
            "S a005 1004 1115 20804 a005 0 0 0 0 5 4 0",
            "R 52 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
        ]
        tw_tups = ncolsim.il_parse(two_web)
        sp_lines = ncolil.split_disjoint_webs(two_web, tw_tups)
        sp_tups = ncolsim.il_parse(sp_lines)
        self.assertEqual(sp_tups[1]["dstr"][0], 0xA001)
        self.assertEqual(sp_tups[2]["srcr"][0], 0xA001)
        self.assertEqual(sp_tups[3]["dstr"][0], sp_tups[4]["srcr"][0])
        self.assertNotEqual(sp_tups[3]["dstr"][0], 0xA001)

    def test_c2sched_x64_dynamic_k8_meta_for_1700_1916_1929(self):
        import c2sched_x64
        expected = {
            "17.00": (0x10012788, 0x100226E8, 0x4F6),
            "19.16": (0x1006B330, 0x10069078, 0x6A5),
            "19.29": (0x100E5C70, 0x100E28B8, 0x705),
            "19.38": (0x100FA738, 0x100F63B0, 0x7A5),
        }
        for ver, exp in expected.items():
            with mock.patch.dict(os.environ, {"C2_BUILD": ver}):
                self.assertEqual(c2sched_x64._opsched_k8_meta(), exp)

    def test_c2ncol_1938_normalization_and_parse(self):
        """The register maps, TLS offsets and FUNC flag words themselves: cargo test -p ncol (build.rs)."""
        import c2ncol
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            # 31-dword blockInfo (depth=2 at +29) packed to 13-dword (depth=2 at +11),
            # 0x88 lifetime stride, and # c2trace base relocated anti-pref globals
            blk_words = ["0"] * 31
            blk_words[29] = "2"
            avail_empty = " ".join("[]" for _ in c2ncol.avail_regs())
            pw_empty = " ".join("[]" for _ in c2ncol.prefwin_regs())
            trace = "\n".join([
                "# c2trace base 6b1c0000 hooks 8",
                'E 0 0 6 0 0 0 0 0 0 0 0 | "?f@@YAHH@Z"',
                f"E 1 0 5 0 0 0 0 0 0 0 0 | 5 10 [0 2] [0 1] [{' '.join(blk_words)}] 1 {avail_empty} {pw_empty}",
                'E 2 0 0 0 0 0 0 0 0 0 0 | "x$1" 3 4 a 1 4 [1 4] [1 4] 1 4 78 6bc1f410 1088 1000 2000',
            ])
            fns = c2ncol.parse_all(trace)
            self.assertEqual(len(fns), 1)
            st = fns[0]["state"]
            self.assertEqual(st["info"][11], 2)
            self.assertEqual(st["anti"], [0x6B1C0000 + 0xA5F3F8, 0x6B1C0000 + 0xA5F404, 0x6B1C0000 + 0xA5F410])
            c = fns[0]["cands"][0]
            self.assertEqual(c["index"], 1)
            self.assertEqual(c["tied"], 112)
            # --il / --cov / --dpa normalization (REGSET, COVBEST, DPA)
            trace2 = "\n".join([
                'E 0 0 6 0 0 0 0 0 0 0 0 | "?g@@YAHH@Z"',
                'E 1 0 9 0 0 0 0 0 0 0 0 | 82ef1a4 11 [0 2 140 0] [0 0 100 100]',
                'E 2 0 0 0 0 0 0 0 0 0 0 | "v$1" 3 4 a 1 4',
                'E 3 0 12 0 0 0 0 0 0 0 0 | 64 168 1 4 64 0',
                'E 4 0 17 0 0 0 0 0 0 0 0 | 168',
            ])
            fns2 = c2ncol.parse_all(trace2)
            self.assertEqual(fns2[0]["regsets"][0]["regs"], [1, 320])
            self.assertEqual(fns2[0]["cands"][0]["covbest"][0]["reg"], 320)
            self.assertEqual(fns2[0]["cands"][0]["dpa"][0], ["cover", 320])

    def test_ncolil_interprocedural_regset_propagation_and_linkage_gate(self):
        import ncolil
        import ncolsim

        # 1. _il_spec_with_func_sym inserts FUNC->sym right after FUNC->sym->name$
        for ver, sym_expr in (
            ("17.00.61030-x64", "tdccc>0>0"),
            ("19.16.27054-x64", "te408>0>0"),
            ("19.29.30159-x64", "te1e4>0>0"),
        ):
            with open(ROOT / "tools" / "c2builds" / f"{ver}.json", encoding="utf-8") as f:
                spec = json.load(f)["hooks"]["il_spec"]
            aug = ncolil._il_spec_with_func_sym(spec)
            parts = aug[1:].split(",")
            self.assertEqual(parts[1], sym_expr)

        # 2. _raw_call_targets distinguishes internal vs external linkage on 19.16 (w[9] & 0x2000) and 19.29 (w[14] & 0x20000000)
        def _call_il(addr, sym_ptr, sym_words):
            sw = " ".join("%x" % w for w in sym_words)
            return [
                f"I {addr} call 1 0 | rax=t0:1008 <- fn:1008",
                f"R {addr} 0 0 100 1010c 1008 0 0 0 1 0 0 0 0 0 0",
                "R 1 0 0 6aa 10001 1008 0 0 10 0 a001 0 0 0 0 0",
                "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
                "R 2 0 0 6ae 10004 1008 0 0 10 0 %x 0 0 0 0 0" % sym_ptr,
                f"S {sw}",
            ]

        w1916_int = [0xBEEF, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0]
        w1916_ext = [0xCAFE, 0, 0, 0, 0, 0, 0, 0, 0, 0x2020, 0, 0, 0, 0, 0, 0]
        t1916 = ncolil._raw_call_targets(_call_il("100", 0xBEEF, w1916_int) + _call_il("200", 0xCAFE, w1916_ext), "19.16.27054-x64")
        self.assertEqual(t1916["100"], (0xBEEF, "fn", True, True))
        self.assertEqual(t1916["200"], (0xCAFE, "fn", True, False))

        w1929_int = [0xBEEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        w1929_ext = [0xCAFE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20200000, 0]
        t1929 = ncolil._raw_call_targets(_call_il("100", 0xBEEF, w1929_int) + _call_il("200", 0xCAFE, w1929_ext), "19.29.30159-x64")
        self.assertEqual(t1929["100"], (0xBEEF, "fn", True, True))
        self.assertEqual(t1929["200"], (0xCAFE, "fn", True, False))

        # 3. Transitive internal IPRA propagates only written Win64 volatiles; external & cyclic calls fall back cleanly
        leaf_post = [
            "B 10",
            "I 20 add 1 0 | rax=v:1008 <- rcx=a:1008 1:1008",
            "R 20 0 0 10 1010c 1008 0 10 0 1 0 0 10",
            "R 21 0 0 70a 10001 1008 0 0 10 0 a001 0 0",
            "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
            "R 22 0 0 70a 10001 1008 0 0 10 0 a002 0 0",
            "S a002 1008 2 0 20804 0 a002 0 0 0 8 0",
            "R 23 0 0 70c 10002 1008 0 0 0 0 0 1 0",
            "S 0",
        ]
        mid_post = ["B 10"] + _call_il("30", 0xBEEF, w1929_int) + [
            "I 40 mov 2 0 | rcx=w:1008 <- rax=v:1008",
            "R 40 0 0 13a 1010c 1008 0 30 0 2 0 0 10",
            "R 41 0 0 70a 10001 1008 0 0 10 0 a003 0 0",
            "S a003 1008 3 0 20804 0 a003 0 0 0 8 0",
            "R 42 0 0 70a 10001 1008 0 0 10 0 a001 0 0",
            "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
        ]
        w1929_mid = [0xD00D, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        w1929_cyc = [0xC1C1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        cyc_post = ["B 10"] + _call_il("50", 0xC1C1, w1929_cyc)
        caller_pre = (
            ["B 10"]
            + _call_il("100", 0xD00D, w1929_mid)
            + _call_il("200", 0xCAFE, w1929_ext)
            + _call_il("300", 0xC1C1, w1929_cyc)
        )
        pairs = [
            ("static_leaf", leaf_post, leaf_post, 0xBEEF),
            ("static_mid", mid_post, mid_post, 0xD00D),
            ("ext_callee", leaf_post, leaf_post, 0xCAFE),
            ("static_cyc", cyc_post, cyc_post, 0xC1C1),
            ("caller", caller_pre, caller_pre, 0xF00D),
        ]
        regsets = ncolil.infer_callee_clobbers(pairs, "19.29.30159-x64")
        self.assertIn("caller", regsets)
        self.assertEqual(regsets["caller"]["100"], {"rax", "rcx"})
        full_win64 = set(ncolsim.CALL_CLOBBER) | ncolil._WIN64_XMM_ALL
        self.assertEqual(regsets["caller"]["200"], full_win64)
        self.assertEqual(regsets["caller"]["300"], full_win64)

        # 4. parse_trace_pairs(..., with_sym=True) preserves sym_ptr
        sample_trace = (
            "# thread 1\n"
            "E 0 1 0 | \"fn_a\" 0x123456\n"
            "T B 10\n"
            "E 1 1 1 | \"fn_a\" 0x123456\n"
            "T B 10\n"
        )
        parsed = ncolil.parse_trace_pairs(sample_trace, with_sym=True)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0][0], "fn_a")
        self.assertEqual(parsed[0][3], 0x123456)

    def test_lift2il64_ymm_tables_and_fh4_eh_integration(self):
        import types
        try:
            import lift2il64 as L
        except ModuleNotFoundError:
            fake_cs = types.ModuleType("capstone")
            fake_cs.CS_ARCH_X86 = 0
            fake_cs.CS_MODE_64 = 0
            fake_cs.CS_AC_READ = 1
            fake_cs.CS_AC_WRITE = 2
            fake_cs.Cs = lambda *a, **kw: None
            fake_x86 = types.ModuleType("capstone.x86")
            fake_x86.X86_OP_REG = 1
            fake_x86.X86_OP_IMM = 2
            fake_x86.X86_OP_MEM = 3
            fake_pe = types.ModuleType("pefile")
            with mock.patch.dict(sys.modules, {"capstone": fake_cs, "capstone.x86": fake_x86, "pefile": fake_pe}):
                import lift2il64 as L

        # 1. Architectural ymm->xmm aliasing and 256-bit vector metadata tables
        for k in range(16):
            self.assertEqual(L.CANON[f"ymm{k}"], f"xmm{k}")
        self.assertEqual((L.VT["yf"], L.VT["yi"], L.VT["yd"]), ("a032", "b032", "c032"))
        self.assertEqual(L.VEX_PACKED_256["vaddps"][0], "_mm256_add_ps")
        self.assertEqual(L.VEX_FMA_256["vfmadd231ps"][0], "_mm256_fmadd_ps")
        self.assertEqual(L.VEX_BCAST_256["vbroadcastss"][0], "_mm256_broadcast_ss")
        # Non-existent MSVC _mm256_* intrinsics must be excluded from VEX_PACKED_256 (fail closed)
        for bad_mn in ("vcmpeqps", "vcmpeqpd", "vcmpunordps", "vcmpunordpd", "vmovhlps", "vmovlhps"):
            self.assertNotIn(bad_mn, L.VEX_PACKED_256)
        for _mn, (intr, *_rest) in L.VEX_PACKED_256.items():
            self.assertIsNone(re.match(r"^_mm256_cmp(eq|lt|le|neq|nlt|nle|ord|unord)_p[sd]$", intr))
            self.assertNotIn(intr, ("_mm256_movehl_ps", "_mm256_movelh_ps"))

        # 2. FH4 is_eh() cache is isolated per-Image (_is_eh_cache), preventing cross-image collisions at identical base VAs
        img_a, img_b = object(), object()
        lf_a = object.__new__(L.Lifter)
        lf_a.img, lf_a.va = img_a, 0x180001000
        lf_b = object.__new__(L.Lifter)
        lf_b.img, lf_b.va = img_b, 0x180001000
        with mock.patch("ehinfo64.funcinfo_of", side_effect=lambda im, va: (va, (), va) if im is img_a else None):
            self.assertTrue(lf_a.is_eh())
            self.assertFalse(lf_b.is_eh())

        # 3. variants() generates EH candidates on FH4 functions even when eh_help is None
        class _FakeLf:
            eh_help = None
            ret_reg = None
            frame_region = None
            ins = []
            def byte_webs(self, w=1):
                return False
            def is_eh(self):
                return True

        fake_lf = _FakeLf()
        def _fake_unit(img, va, size, opts=None):
            return ("// opts=%r\nvoid f(){}\n" % (sorted((opts or {}).items()),), fake_lf)

        with mock.patch.object(L, "unit", side_effect=_fake_unit):
            alts = L.variants(img_a, 0x180001000, 16)
        self.assertTrue(any(o.get("eh") == "try" for o, _ in alts))
        self.assertTrue(any(o.get("eh") == "swallow" for o, _ in alts))

        # 4. If real capstone is present, verify 256-bit VEX lifting and fail-closed 512-bit zmm rejection
        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            return

        # vmovaps ymm0, [rcx]; vbroadcastss ymm1, [rdx]; vfmadd231ps ymm0, ymm1, [r8]; vmovaps [r9], ymm0; vzeroupper; ret
        code_256 = bytes.fromhex("c5fc2801 c4e27d180a c4c275b800 c4c17c2901 c5f877 c3")
        class _TinyImg:
            def __init__(self, raw):
                self._raw = raw
                self.base = 0x180000000
                self.md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
                self.md.detail = True
            def insns(self, va, size):
                return list(self.md.disasm(self._raw[:size], va))
            def read(self, va, n):
                return b"\x00" * n

        img256 = _TinyImg(code_256)
        src, _ = L.unit(img256, 0x180001000, len(code_256))
        self.assertIn("#include <immintrin.h>", src)
        self.assertIn("_mm256_load_ps", src)
        self.assertIn("_mm256_broadcast_ss", src)
        self.assertIn("_mm256_fmadd_ps", src)
        self.assertIn("_mm256_store_ps", src)

        # EVEX 512-bit: vaddps zmm0, zmm1, zmm2; ret -> must fail closed
        code_512 = bytes.fromhex("62f1744858c2 c3")
        lf512 = L.Lifter(_TinyImg(code_512), 0x180001000, len(code_512))
        with self.assertRaisesRegex(L.Unsupported, "512-bit VEX"):
            lf512.run()

        # F1: 256-bit vcmpeqpd (no _mm256_cmpeq_pd in MSVC immintrin.h) must fail closed
        code_cmp256 = bytes.fromhex("c5f5c2c200 c3")
        with self.assertRaisesRegex(L.Unsupported, "256-bit VEX"):
            L.unit(_TinyImg(code_cmp256), 0x180001000, len(code_cmp256))

        # F2: vwrite cross-width + cross-type vector cast join (yf -> f -> i) must not raise KeyError
        # test ecx,ecx; je +6; vmovaps ymm0,[rdx]; jmp +5; vmovdqa xmm0,[r8]; vpxor xmm0,xmm0,xmm2; vmovdqa [r9],xmm0; vzeroupper; ret
        code_join = bytes.fromhex("85c9 7406 c5fc2802 eb05 c4c1796f00 c5f9efc2 c4c1797f01 c5f877 c3")
        src_join, _ = L.unit(_TinyImg(code_join), 0x180001000, len(code_join))
        self.assertIn("_mm256_castps256_ps128", src_join)
        self.assertIn("_mm_castps_si128", src_join)

        # F4: vzeroall must fail closed (never silently dropped as a no-op)
        code_vza = bytes.fromhex("c5fc77 c3")
        with self.assertRaisesRegex(L.Unsupported, "vzeroall"):
            L.unit(_TinyImg(code_vza), 0x180001000, len(code_vza))

        # F5: aligned 32-byte global vmovaps emits align(32), and __m256 return without vzeroupper is preserved
        # vmovaps ymm0, [rip + 0x1ff8] (8 B -> 0x180003000, 32-byte aligned); ret
        code_ret_g32 = bytes.fromhex("c5fc2805f81f0000 c3")
        src_g32, _ = L.unit(_TinyImg(code_ret_g32), 0x180001000, len(code_ret_g32))
        self.assertIn("__declspec(align(32)) unsigned char g_180003000[];", src_g32)
        self.assertIn("__m256 FUN_180001000(", src_g32)
        self.assertIn("void FUN_180001000(", src)  # vzeroupper-terminated void fn stays void

    def test_ehinfo64_ijmp_iscatch_isseparated_and_xdata_fixes(self):
        import io
        import struct
        import types
        import ehinfo64
        try:
            import xdata
        except ModuleNotFoundError:
            with mock.patch.dict(sys.modules, {"pefile": types.ModuleType("pefile")}):
                import xdata

        # 1. ehinfo64.cleanup() decodes indirect RIP-relative tail-jump thunks (jmp qword ptr [rip + disp])
        class _FakeMem:
            def __init__(self, disp):
                self.disp = disp
        class _FakeOp:
            def __init__(self, typ, disp=0):
                self.type = typ
                self.mem = _FakeMem(disp)
        class _FakeInsn:
            def __init__(self, addr, size, mn, op_str, ops=()):
                self.address = addr
                self.size = size
                self.mnemonic = mn
                self.op_str = op_str
                self.operands = list(ops)
        class _FakeThunkImg:
            def insns(self, va, n):
                return [
                    _FakeInsn(va, 4, "lea", "rcx, [rdx + 0x20]"),
                    _FakeInsn(va + 4, 6, "jmp", "qword ptr [rip + 0x100]", [_FakeOp(3, 0x100)]),
                ]

        frame = {"pushes": [], "alloc": 0x40, "saves": {}, "xsaves": {}, "fpreg": None, "total": 0x40}
        cl = ehinfo64.cleanup(_FakeThunkImg(), 0x180002000, frame, names={0x18000210A: "__imp_dtor"})
        self.assertEqual(len(cl["calls"]), 1)
        self.assertEqual(cl["calls"][0]["via"], "ijmp")
        self.assertEqual(cl["calls"][0]["target"], 0x18000210A)
        self.assertEqual(cl["calls"][0]["rcx"], ("frame", 0x20))
        self.assertEqual(cl["calls"][0]["name"], "__imp_dtor")

        # F6: cleanup() guards missing/non-mem operands and rejects out-of-image RIP-relative ijmp/icall targets
        class _FakeBoundedThunkImg:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x10000
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, ins_list):
                self._ins = ins_list
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
            def insns(self, va, n):
                return self._ins

        oob_img = _FakeBoundedThunkImg([
            _FakeInsn(0x180001000, 6, "jmp", "qword ptr [rip + 0x70000000]", [_FakeOp(3, 0x70000000)]),
        ])
        self.assertEqual(ehinfo64.cleanup(oob_img, 0x180001000, frame)["calls"], [])
        malformed_img = _FakeBoundedThunkImg([
            _FakeInsn(0x180001000, 6, "call", "qword ptr [rip + 0x10]", []),
            _FakeInsn(0x180001006, 6, "jmp", "qword ptr [rip + 0x10]", [_FakeOp(1, 0x10)]),
        ])
        self.assertEqual(ehinfo64.cleanup(malformed_img, 0x180001000, frame)["calls"], [])

        # 2. ehinfo64._eh_info_fh4() parses isCatch (hdr & 0x01) dispFrame and isSeparated (hdr & 0x02) SepIPtoStateMap4
        buf = bytearray(0x500)
        buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", buf, 0x108, 0x180, 0x200)
        # FuncInfo4 at 0x200: hdr=0x2B (isCatch=1 | isSeparated=2 | UnwindMap=8 | EHs=0x20),
        # dispUnwindMap=0x220, dispIPtoStateMap=0x260, dispFrame=0x50 (2-byte enc: (0x50<<2)|1 = 0x141 -> 0x41, 0x01)
        buf[0x200] = 0x2B
        struct.pack_into("<II", buf, 0x201, 0x220, 0x260)
        buf[0x209:0x20B] = bytes([0x41, 0x01])
        # UnwindMap4 at 0x220: 1 entry (type 0, no action)
        buf[0x220:0x222] = bytes([0x02, 0x00])
        # SepIPtoStateMap4 at 0x260: count=2 (0x04), chunk0=(0x40, 0x280), chunk1=(0x300, 0x290)
        buf[0x260] = 0x04
        struct.pack_into("<IIII", buf, 0x261, 0x40, 0x280, 0x300, 0x290)
        # Chunk 0 IP2State at 0x280: 1 entry (+0x08 -> state 0)
        buf[0x280:0x283] = bytes([0x02, 0x10, 0x02])
        # Chunk 1 IP2State at 0x290: 1 entry (+0x10 -> state -1)
        buf[0x290:0x293] = bytes([0x02, 0x20, 0x00])

        class _FakeFh4Img:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x500
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, data):
                self._d = bytes(data)
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
                self._ehinfo_pdata = {self.base + 0x40: (self.base + 0x90, self.base + 0x100)}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n]

        fimg = _FakeFh4Img(buf)
        finfo = ehinfo64.eh_info(fimg, fimg.base + 0x40)
        self.assertIsNotNone(finfo)
        self.assertTrue(finfo["is_catch"])
        self.assertTrue(finfo["is_separated"])
        self.assertEqual(finfo["disp_frame"], 0x50)
        self.assertEqual(finfo["ip2state"], [(fimg.base + 0x48, 0), (fimg.base + 0x310, -1)])
        self.assertIn("dispFrame=0x50", ehinfo64.describe(finfo))

        # F3: Truncated/empty FH4 buffers never crash _fh4_u, _is_fh4, or _eh_info_fh4
        with self.assertRaises(ValueError):
            ehinfo64._fh4_u(b"\x0f\x01", 0)
        # 3a. Truncated BBTFlags varint at EOF
        tbuf_bbt = bytearray(0x120)
        tbuf_bbt[0x11A:] = bytes([0x2C, 0x0F, 0x01, 0x02, 0x03, 0x04])  # hdr=BBT|Unwind|EHs, 5-byte BBT truncated
        class _ShortImg(_FakeFh4Img):
            def __init__(self, data, sz=None):
                super().__init__(data)
                self.pe.OPTIONAL_HEADER = type("_O", (), {"SizeOfImage": sz or len(data)})()
        self.assertFalse(ehinfo64._is_fh4(_ShortImg(tbuf_bbt), 0x18000011E))
        # 3b. Truncated isCatch dispFrame varint at EOF
        tbuf_catch = bytearray(0x10A)
        tbuf_catch[0x100] = 0x29  # isCatch|UnwindMap|EHs
        struct.pack_into("<II", tbuf_catch, 0x101, 0x40, 0x50)
        tbuf_catch[0x109] = 0x0F  # needs 5 bytes, only 1 byte left
        self.assertFalse(ehinfo64._is_fh4(_ShortImg(tbuf_catch), 0x180000100))
        # 3c/3d/3e. Empty/truncated UnwindMap4, TryBlockMap4, IPtoStateMap4, and SepIPtoStateMap4
        trunc_buf = bytearray(0x300)
        trunc_buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", trunc_buf, 0x108, 0x180, 0x200)
        # FuncInfo4: UnwindMap(0x220) + TryBlockMap(0x240) + SepIPtoState(0x260)
        trunc_buf[0x200] = 0x3A
        struct.pack_into("<III", trunc_buf, 0x201, 0x220, 0x240, 0x260)
        # Map each table to truncated/empty bytes via custom reader
        class _TruncTableImg(_ShortImg):
            def __init__(self, data, overrides):
                super().__init__(data)
                self._ov = overrides
            def read(self, va, n):
                rva = va - self.base
                if rva in self._ov:
                    return self._ov[rva]
                return super().read(va, n)

        timg = _TruncTableImg(trunc_buf, {
            0x220: bytes([0x04, 0x0A, 0x10]),  # truncated UnwindMap4 typ=2 entry
            0x240: bytes([0x02, 0x0F]),        # truncated TryBlockMap4 varint
            0x260: b"",                         # empty SepIPtoStateMap4
        })
        tinfo = ehinfo64.eh_info(timg, timg.base + 0x40)
        self.assertIsNotNone(tinfo)
        self.assertEqual((tinfo["states"], tinfo["tries"], tinfo["ip2state"]), ([], [], []))
        # Flat IPtoStateMap4 truncated mid-entry
        trunc_buf[0x200] = 0x28  # UnwindMap + flat IPtoStateMap4
        struct.pack_into("<II", trunc_buf, 0x201, 0x220, 0x260)
        timg2 = _TruncTableImg(trunc_buf, {0x220: b"", 0x260: bytes([0x04, 0x0F])})
        tinfo2 = ehinfo64.eh_info(timg2, timg2.base + 0x40)
        self.assertIsNotNone(tinfo2)
        self.assertEqual((tinfo2["states"], tinfo2["ip2state"]), ([], []))

        # 3. xdata.eh_handler_info() rejects __GSHandlerCheck GSData pointing into PE header or .text
        pe_mm = bytearray(0x3000)
        pe_mm[0:2] = b"MZ"
        struct.pack_into("<I", pe_mm, 0x3C, 0x80)
        pe_mm[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", pe_mm, 0x80 + 6, 2)     # NumberOfSections = 2
        struct.pack_into("<H", pe_mm, 0x80 + 20, 0xF0) # SizeOfOptionalHeader
        sh0 = 0x80 + 24 + 0xF0
        # Section 0: .text at 0x1000..0x2000 (executable: 0x60000020)
        pe_mm[sh0:sh0 + 5] = b".text"
        struct.pack_into("<III", pe_mm, sh0 + 8, 0x1000, 0x1000, 0x1000)
        struct.pack_into("<I", pe_mm, sh0 + 36, 0x60000020)
        # Section 1: .rdata at 0x2000..0x3000 (non-executable: 0x40000040)
        sh1 = sh0 + 40
        pe_mm[sh1:sh1 + 6] = b".rdata"
        struct.pack_into("<III", pe_mm, sh1 + 8, 0x1000, 0x2000, 0x1000)
        struct.pack_into("<I", pe_mm, sh1 + 36, 0x40000040)
        # Put FH4-looking bytes inside .text at 0x1200 (simulating __GSHandlerCheck GSData=0x1200)
        pe_mm[0x1200] = 0x28
        struct.pack_into("<II", pe_mm, 0x1201, 0x2200, 0x2240)
        # Put valid FH4 bytes inside .rdata at 0x2100
        pe_mm[0x2100] = 0x28
        struct.pack_into("<II", pe_mm, 0x2101, 0x2200, 0x2240)
        # UNWIND_INFO at 0x2020 pointing to .text 0x1200 -> must classify as "other", NOT "FH4"
        pe_mm[0x2020:0x2024] = bytes([0x19, 0x08, 0x00, 0x00])
        struct.pack_into("<II", pe_mm, 0x2024, 0x1010, 0x1200)
        self.assertEqual(xdata.eh_handler_info(pe_mm, 0x2020), (3, 0x1010, 0x1200, "other"))
        # UNWIND_INFO at 0x2040 pointing to .rdata 0x2100 -> must classify as "FH4"
        pe_mm[0x2040:0x2044] = bytes([0x19, 0x08, 0x00, 0x00])
        struct.pack_into("<II", pe_mm, 0x2044, 0x1010, 0x2100)
        self.assertEqual(xdata.eh_handler_info(pe_mm, 0x2040), (3, 0x1010, 0x2100, "FH4"))

        # 4. xdata.entries() skips trailing zero-padding entries
        pd_bytes = xdata.RT.pack(0x1000, 0x1040, 0x2000) + xdata.RT.pack(0, 0, 0) + xdata.RT.pack(0x1040, 0x1040, 0x2010)
        self.assertEqual(xdata.entries(pd_bytes), [(0x1000, 0x1040, 0x2000)])

        # 5. xdata.main(argv) honors argv and escapes '%' in __doc__ under Python 3.14 argparse
        buf_out = io.StringIO()
        with mock.patch("sys.stdout", buf_out):
            with self.assertRaises(SystemExit) as cm:
                xdata.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("9.2%", buf_out.getvalue())

    @staticmethod
    def _mem_img(code_bytes, base=0x180000000, va=0x180001000):
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True

        class _MemImg:
            def __init__(self):
                self.base = base
                self.md = md
                self.dir64 = set()

            def read(self, addr, n):
                off = addr - va
                return code_bytes[off:off + n] if 0 <= off < len(code_bytes) else b""

            def is_ro(self, _addr, _n):
                return False

            def insns(self, addr, size):
                return list(self.md.disasm(self.read(addr, size), addr))

            def tls_start(self):
                return None

            def is_code(self, addr):
                return va <= addr < va + len(code_bytes)

        return _MemImg(), va, len(code_bytes)

    def test_lift2il64_vex_void_ret_scalar_minmax_and_ordered_cmp(self):
        import lift2il64

        # 1. Void 128-bit packed VEX function where xmm0 is scratch consumed by store:
        #    vmovups xmm0, [rcx]; vaddps xmm0, xmm0, [rdx]; vmovups [r8], xmm0; ret
        void_packed = bytes.fromhex("c5f81001 c5f85802 c4c1781100 c3")
        img, va, sz = self._mem_img(void_packed)
        text, lf = lift2il64.unit(img, va, sz)
        self.assertIsNone(lf.ret_reg)
        self.assertTrue(lf.ret_ambiguous)
        self.assertTrue(lf.ret_xmm_alt)
        self.assertIn("void FUN_180001000(", text)
        self.assertNotIn("_mm_cvtss_f32", text)
        # variants() still retains the xmm0 fallback probe
        var_opts = [o for o, _ in lift2il64.variants(img, va, sz)]
        self.assertIn({"ret": "xmm0"}, var_opts)

        # 2. Void 128-bit VEX function where vxorps xmm0,xmm0,xmm0 is consumed by vmaxps:
        #    vmovups xmm1, [rcx]; vxorps xmm0, xmm0, xmm0; vmaxps xmm1, xmm1, xmm0; vmovups [rdx], xmm1; ret
        void_zero = bytes.fromhex("c5f81009 c5f857c0 c5f05fc8 c5f8110a c3")
        img, va, sz = self._mem_img(void_zero)
        text, lf = lift2il64.unit(img, va, sz)
        self.assertIsNone(lf.ret_reg)
        self.assertIn("void FUN_180001000(", text)

        # 3. Genuine scalar VEX float return stays float (not suppressed):
        #    vaddss xmm0, xmm0, xmm1; ret
        scalar_ret = bytes.fromhex("c5fa58c1 c3")
        img, va, sz = self._mem_img(scalar_ret)
        text, lf = lift2il64.unit(img, va, sz)
        self.assertEqual(lf.ret_reg, "xmm0")
        self.assertIn("float FUN_180001000(", text)

        # 4. Scalar VEX min/max (vmaxss/vminss) lifts directly via IEEE/NaN-preserving ternary without _mm_set_ss:
        #    vmaxss xmm2, xmm0, xmm1; vminss xmm0, xmm3, xmm2; ret
        scalar_minmax = bytes.fromhex("c5fa5fd1 c5e25dc2 c3")
        img, va, sz = self._mem_img(scalar_minmax)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertNotIn("_mm_set_ss", text)
        self.assertNotIn("_mm_cvtss_f32", text)
        self.assertRegex(text, r"\(\(float\)\(a0\) > \(float\)\(a1\)\) \? \(float\)\(a0\) : \(float\)\(a1\)")
        self.assertRegex(text, r"\(\(float\)\(a3\) < v\d+\) \? \(float\)\(a3\) : v\d+")

        # 5. Scalar VEX vcomiss + jbe lifts as ordered `>` (exact NaN semantics) rather than `!(<=)`:
        #    vcomiss xmm0, xmm1; jbe +4; vaddss xmm0, xmm0, xmm2; ret
        vex_cmp_jbe = bytes.fromhex("c5f82fc1 7604 c5fa58c2 c3")
        img, va, sz = self._mem_img(vex_cmp_jbe)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("if ((float)(a0) > (float)(a1)) {", text)
        self.assertNotIn("!(", text)

    def test_lift2il64_branch_clamp_inplace_sub_and_byte_and_cmov(self):
        import lift2il64

        # Synthetic x64 function exercising:
        # - multi-branch in-place 32-bit updates on parameter a1 (edx): `add edx, 7`, `sub edx, 5`, `xor edx, 3`
        # - destructive byte-mask `and cl, 0x40; cmove eax, edx`
        #   00: f6 c1 03          test cl, 3
        #   03: 75 05             jne +5 (0x0a)
        #   05: 83 c2 07          add edx, 7
        #   08: eb 0d             jmp +13 (0x17)
        #   0a: f6 c1 10          test cl, 0x10
        #   0d: 74 05             je +5 (0x14)
        #   0f: 83 ea 05          sub edx, 5
        #   12: eb 03             jmp +3 (0x17)
        #   14: 83 f2 03          xor edx, 3
        #   17: 8b c2             mov eax, edx
        #   19: f7 d8             neg eax
        #   1b: 80 e1 40          and cl, 0x40
        #   1e: 0f 44 c2          cmove eax, edx
        #   21: c3                ret
        code = bytes.fromhex(
            "f6c103 7505 83c207 eb0d f6c110 7405 83ea05 eb03 83f203 8bc2 f7d8 80e140 0f44c2 c3"
        )
        img, va, sz = self._mem_img(code)
        text, _ = lift2il64.unit(img, va, sz)
        # Parameter a1 coalesced across in-place branches and `sub edx, 5` kept signed int
        self.assertIn("a1 = (int)((int)(a1) - (int)5);", text)
        # Destructive `and cl, 0x40; cmove eax, edx` lifted as if-statement form, not ternary
        self.assertRegex(text, r"v\d+ = \(unsigned int\)\(\(unsigned int\)\(a1\)\); if \(v\d+ != \(unsigned char\)0\) v\d+ = \(unsigned int\)\(v\d+\);")
        self.assertNotIn("? (unsigned int)(a1) :", text)

        # Control: non-destructive `test cl, 0x40; cmove eax, edx` keeps ternary form
        test_cmov = bytes.fromhex("8bc2 f7d8 f6c140 0f44c2 c3")
        img2, va2, sz2 = self._mem_img(test_cmov)
        text2, _ = lift2il64.unit(img2, va2, sz2)
        self.assertIn("?", text2)
        self.assertNotIn("if (", text2)

    def test_lift2il64_andb_cmov_aliasing_and_sub_flag_coalescing_guards(self):
        import lift2il64

        # Reproducer 1A: `and cl, 0x40; cmove edx, r8d; dec r9d; jne loop; mov eax, edx; ret`
        # dst (a1/edx) aliases cur (a1/edx) -> must fall back to ternary, never clobber a1 before testing!
        rep1a = bytes.fromhex("80e140 410f44d0 41ffc9 75f4 8bc2 c3")
        img, va, sz = self._mem_img(rep1a)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("?", text)
        self.assertNotRegex(text, r"a1 = [^\n]*; if \(")

        # Reproducer 1B: `and cl, 0x40; jne +3; cmove ecx, edx; dec r9d; jne loop; mov eax, ecx; ret`
        # dst (a0/ecx) aliases both flag operand a0 and cur -> must fall back to ternary!
        rep1b = bytes.fromhex("80e140 7503 0f44ca 41ffc9 75f3 8bc1 c3")
        img, va, sz = self._mem_img(rep1b)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("?", text)
        self.assertNotRegex(text, r"a0 = [^\n]*; if \(")

        # cmovne aliasing variant 1: dst (a0/ecx) aliases flag operand a0 -> must fall back to ternary
        rep_ne_flag = bytes.fromhex("80e140 7503 0f45ca 41ffc9 75f3 8bc1 c3")
        img, va, sz = self._mem_img(rep_ne_flag)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("?", text)
        self.assertNotRegex(text, r"a0 = [^\n]*; if \(")

        # cmovne aliasing variant 2: dst (edx/a1) aliases memory-base of alt ([rdx]) -> must fall back to ternary
        # (2-statement `a1 = (unsigned int)a1; if (...) a1 = *(unsigned int*)a1;` would truncate pointer a1!)
        rep_ne_alt = bytes.fromhex("80e140 0f4512 41ffc9 75f5 8bc2 c3")
        img, va, sz = self._mem_img(rep_ne_alt)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("?", text)
        self.assertNotRegex(text, r"a1 = [^\n]*; if \(")

        # Reproducer 2: `sub edx, 5; jb` inside multi-branch update -> must NOT coalesce a1, preserving
        # borrow comparison against 5 instead of collapsing to unsigned >= 0 tautology!
        #   00: f6 c1 03    test cl, 3
        #   03: 75 05       jne +5 (0x0a)
        #   05: 83 c2 07    add edx, 7
        #   08: eb 08       jmp +8 (0x12)
        #   0a: 83 ea 05    sub edx, 5
        #   0d: 72 03       jb +3 (0x12)
        #   0f: 83 f2 03    xor edx, 3
        #   12: 8b c2       mov eax, edx
        #   14: c3          ret
        rep2 = bytes.fromhex("f6c103 7505 83c207 eb08 83ea05 7203 83f203 8bc2 c3")
        img, va, sz = self._mem_img(rep2)
        text, _ = lift2il64.unit(img, va, sz)
        self.assertIn("(unsigned int)(a1) >= (unsigned int)5", text)
        self.assertNotIn(">= (unsigned int)0", text)

    def test_ncolil_modern_copy_ops_include_vmovups_vmovupd(self):
        import ncolil
        import ncolsim

        for op in ("vmovss", "vmovsd", "vmovaps", "vmovapd", "vmovups", "vmovupd", "vmovdqa", "vmovdqu"):
            self.assertIn(op, ncolil.MODERN_COPY_OPS)
        # Verify reg-to-reg vmovups/vmovupd copies are recognized for 19.16/19.29 without altering 17.00
        for ver in ("19.16.27054-x64", "19.29.30159-x64"):
            with ncolil._ncolsim_build_ctx(ver):
                self.assertTrue(ncolsim._copy_op({"kind": "I", "op": "vmovups", "words": []}))
                self.assertTrue(ncolsim._copy_op({"kind": "I", "op": "vmovupd", "words": []}))
        with ncolil._ncolsim_build_ctx("17.00.61030-x64"):
            self.assertNotIn("vmovups", ncolsim.COPY_OPS)
            self.assertNotIn("vmovupd", ncolsim.COPY_OPS)

    def test_lift2il64_factor_common_float_tail(self):
        import lift2il64

        # 1. End-to-end synthetic AVX2 scalar double diamond with duplicated `(a0 - a3) + q` tail
        #    (mirrors MSVC /O2 /arch:AVX2 late tail-duplication shape without external binaries):
        #    00: c5 fb 59 ea    vmulsd xmm5, xmm0, xmm2
        #    04: c5 f3 59 e3    vmulsd xmm4, xmm1, xmm3
        #    08: c5 f8 28 f0    vmovaps xmm6, xmm0
        #    0c: c5 d3 5c c4    vsubsd xmm0, xmm5, xmm4
        #    10: c5 f9 2f c8    vcomisd xmm1, xmm0
        #    14: 76 14          jbe +0x14 (0x2a)
        #    16: c5 cb 5e d3    vdivsd xmm2, xmm6, xmm3
        #    1a: c5 eb 58 e0    vaddsd xmm4, xmm2, xmm0
        #    1e: c5 cb 5c c3    vsubsd xmm0, xmm6, xmm3
        #    22: c5 fb 58 c4    vaddsd xmm0, xmm0, xmm4
        #    26: c3             ret
        #    27: 90 90 90       nop; nop; nop
        #    2a: c5 fb 5c e2    vsubsd xmm4, xmm0, xmm2
        #    2e: c5 cb 5c c3    vsubsd xmm0, xmm6, xmm3
        #    32: c5 fb 58 c4    vaddsd xmm0, xmm0, xmm4
        #    36: c3             ret
        vex_f64_tail = bytes.fromhex(
            "c5fb59ea c5f359e3 c5f828f0 c5d35cc4 c5f92fc8 7614"
            " c5cb5ed3 c5eb58e0 c5cb5cc3 c5fb58c4 c3 909090"
            " c5fb5ce2 c5cb5cc3 c5fb58c4 c3"
        )
        img, va, sz = self._mem_img(vex_f64_tail)
        joined, _ = lift2il64.unit(img, va, sz)
        self.assertIn("    } else {", joined)
        self.assertEqual(joined.count("return (double)("), 1)
        self.assertEqual(joined.count("- (double)(a3));"), 1)
        # Opt-out `notailjoin` skips factoring cleanly
        unjoined, _ = lift2il64.unit(img, va, sz, {"notailjoin": 1})
        self.assertNotIn("    } else {", unjoined)
        self.assertEqual(unjoined.count("return (double)("), 2)

        # 2. Direct unit tests for strict guards & IEEE/NaN operand-order preservation
        base_tpl = """double FUN_180001000(double a0, double a1, double a2, double a3)
{{
    double v1001;
    double v1002;
    double v1003;
    double v1004;
    double v1005;
    double v1006;
    double v1007;
    double v1008;
    v1001 = (double)((double)(a0));
    v1002 = (double)((double)(a1) * (double)(a2));
    if ((double)(a1) > v1002) {{
        {arm1_pre}v1003 = (double)(v1002 + (double)(a3));
        v1004 = (double)({expr1});
        v1005 = (double)({comb1});
        return (double)(v1005);
    }}
    {arm2_pre}v1006 = (double)(v1002 - (double)(a2));
    v1007 = (double)({expr2});
    v1008 = (double)({comb2});
    return (double)(v1008);
}}
"""
        # Immutable param-copy alias normalization + right-operand order preserved (`join - t1`)
        alias_src = base_tpl.format(
            arm1_pre="", arm2_pre="",
            expr1="v1001 + (double)(a3)", expr2="(double)(a0) + (double)(a3)",
            comb1="v1003 - v1004", comb2="v1006 - v1007",
        )
        alias_out = lift2il64.factor_common_float_tail(alias_src)
        self.assertIn("    } else {", alias_out)
        self.assertIn("    v1004 = (double)((double)(a0) + (double)(a3));", alias_out)
        self.assertIn("    v1005 = (double)(v1003 - v1004);", alias_out)
        self.assertNotIn("double v1007;", alias_out)
        self.assertNotIn("double v1008;", alias_out)

        # Must NEVER commute operands across arms (`t1 + q1` vs `q2 + t2`)
        commuted = base_tpl.format(
            arm1_pre="", arm2_pre="",
            expr1="v1001 - (double)(a3)", expr2="v1001 - (double)(a3)",
            comb1="v1004 + v1003", comb2="v1006 + v1007",
        )
        self.assertEqual(lift2il64.factor_common_float_tail(commuted), commuted)

        # Non-matching tails must NOT fire
        diff_tails = base_tpl.format(
            arm1_pre="", arm2_pre="",
            expr1="v1001 - (double)(a3)", expr2="v1001 + (double)(a3)",
            comb1="v1004 + v1003", comb2="v1007 + v1006",
        )
        self.assertEqual(lift2il64.factor_common_float_tail(diff_tails), diff_tails)

        # Mutable pre-branch variable guard: v1002 modified in arm1 -> must NOT fire
        mut_var = base_tpl.format(
            arm1_pre="v1002 = (double)(v1002 + 1.0);\n        ", arm2_pre="",
            expr1="v1002 - (double)(a3)", expr2="v1002 - (double)(a3)",
            comb1="v1004 + v1003", comb2="v1007 + v1006",
        )
        self.assertEqual(lift2il64.factor_common_float_tail(mut_var), mut_var)

        # Reassigned param-copy alias guard: v1001 modified in arm1 -> must NOT normalize/fire
        mut_alias = base_tpl.format(
            arm1_pre="v1001 = (double)(v1001 + 1.0);\n        ", arm2_pre="",
            expr1="v1001 - (double)(a3)", expr2="(double)(a0) - (double)(a3)",
            comb1="v1004 + v1003", comb2="v1007 + v1006",
        )
        self.assertEqual(lift2il64.factor_common_float_tail(mut_alias), mut_alias)

        # Impure expressions (memory dereference or function call) -> must NOT fire
        for impure in ("*(double*)((char*)(a0) + 8)", "FUN_180002000(a0)"):
            impure_src = base_tpl.format(
                arm1_pre="", arm2_pre="",
                expr1=impure, expr2=impure,
                comb1="v1004 + v1003", comb2="v1007 + v1006",
            )
            self.assertEqual(lift2il64.factor_common_float_tail(impure_src), impure_src)

        # Float/double strict type preservation: mixed float decls must NOT fire
        mixed_ty = alias_src.replace("double v1007;", "float v1007;")
        self.assertEqual(lift2il64.factor_common_float_tail(mixed_ty), mixed_ty)

    def test_lift2il64_gs_cookie_verification_stripping_and_nearmiss_guards(self):
        import struct
        import capstone
        import lift2il64

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True

        def rel32(from_va, ins_len, target_va):
            return struct.pack("<i", target_va - (from_va + ins_len))

        def make_helper(helper_va, cookie_va, fail_va, style):
            # Assemble exact 8-instruction MSVC __security_check_cookie for 17.00 / 19.16 / 19.29
            buf = bytearray()
            buf += b"\x48\x3b\x0d" + rel32(helper_va, 7, cookie_va)  # cmp rcx, [rip + cookie_va]
            if style == "19.16":
                buf += b"\xf2\x75\x12"                                # bnd jne +0x1c (i7)
                buf += b"\x48\xc1\xc1\x10"                            # rol rcx, 0x10
                buf += b"\x66\xf7\xc1\xff\xff"                        # test cx, 0xffff
                buf += b"\xf2\x75\x02"                                # bnd jne +0x18 (i6)
                buf += b"\xf2\xc3"                                    # bnd ret
            elif style == "17.00":
                buf += b"\x75\x11"                                    # jne +0x1a (i7)
                buf += b"\x48\xc1\xc1\x10"                            # rol rcx, 0x10
                buf += b"\x66\xf7\xc1\xff\xff"                        # test cx, 0xffff
                buf += b"\x75\x02"                                    # jne +0x16 (i6)
                buf += b"\xf3\xc3"                                    # repz ret
            else:  # 19.29
                buf += b"\x75\x10"                                    # jne +0x19 (i7)
                buf += b"\x48\xc1\xc1\x10"                            # rol rcx, 0x10
                buf += b"\x66\xf7\xc1\xff\xff"                        # test cx, 0xffff
                buf += b"\x75\x01"                                    # jne +0x15 (i6)
                buf += b"\xc3"                                        # ret
            buf += b"\x48\xc1\xc9\x10"                                # ror rcx, 0x10
            buf += b"\xe9" + rel32(helper_va + len(buf), 5, fail_va)  # jmp fail_va
            return bytes(buf)

        class _CodeMapImg:
            def __init__(self, chunks, base=0x180000000):
                self.base = base
                self.md = md
                self.dir64 = set()
                self._chunks = dict(chunks)

            def read(self, addr, n):
                for cva, data in self._chunks.items():
                    if cva <= addr < cva + len(data):
                        off = addr - cva
                        return data[off:off + n]
                return b""

            def is_ro(self, _addr, _n):
                return False

            def insns(self, addr, size):
                return list(self.md.disasm(self.read(addr, size), addr))

            def tls_start(self):
                return None

            def is_code(self, addr):
                return any(cva <= addr < cva + len(data) for cva, data in self._chunks.items())

        func_va = 0x180001000
        helper_va = 0x180001800
        ilt_va = 0x180001700
        fail_va = 0x180001900
        non_crt_va = 0x180001a00
        cookie_va = 0x180010008

        # 1. Helper verification across 17.00 (repz ret), 19.16 (bnd jne / bnd ret), 19.29 (plain), + ILT thunk
        for style in ("17.00", "19.16", "19.29"):
            hbytes = make_helper(helper_va, cookie_va, fail_va, style)
            ilt_bytes = b"\xe9" + rel32(ilt_va, 5, helper_va)
            img = _CodeMapImg({
                helper_va: hbytes,
                ilt_va: ilt_bytes,
                non_crt_va: b"\x53\x48\x83\xec\x20\x8b\xc1\x48\x83\xc4\x20\x5b\xc3",
            })
            self.assertEqual(lift2il64._verify_gs_check_cookie(img, helper_va), (True, cookie_va))
            self.assertEqual(lift2il64._verify_gs_check_cookie(img, ilt_va), (True, cookie_va))
            self.assertEqual(lift2il64._verify_gs_check_cookie(img, non_crt_va), (False, None))
            self.assertIn(helper_va, img._gs_check_cache)

        def build_one_exit(check_target, mode="clean", frame_lea=False):
            code = bytearray()
            cur = lambda: func_va + len(code)
            code += b"\x48\x83\xec\x38"                               # sub rsp, 0x38
            code += b"\x48\x8b\x05" + rel32(cur(), 7, cookie_va)      # mov rax, [rip + cookie_va]
            code += b"\x48\x33\xc4"                                   # xor rax, rsp
            code += b"\x48\x89\x44\x24\x28"                           # mov [rsp + 0x28], rax  (fo = -0x10)
            if frame_lea:
                # lea r8, [rsp + 0x10] (fo = -0x28) + dword store at [rsp + 0x10] (only 4B accessed,
                # leaving 20B trailing buffer up to cookie_fo = -0x10)
                code += b"\x4c\x8d\x44\x24\x10"                       # lea r8, [rsp + 0x10]
                code += b"\x89\x4c\x24\x10"                           # mov dword ptr [rsp + 0x10], ecx
            if mode == "extra_reg_use":
                code += b"\x4c\x8b\xc0\x41\x03\xc8"                   # mov r8, rax; add ecx, r8d
            elif mode == "extra_slot_read":
                code += b"\x4c\x8b\x44\x24\x28\x41\x03\xc8"           # mov r8, [rsp+0x28]; add ecx, r8d
            elif mode == "overlap_slot_write":
                code += b"\x31\x4c\x24\x2c"                           # xor dword ptr [rsp+0x2c], ecx
            elif mode == "lea_cookie_slot":
                code += b"\x4c\x8d\x44\x24\x28\x41\x03\xc8"           # lea r8, [rsp+0x28]; add ecx, r8d
            code += b"\x8b\xc1\x03\xc2"                               # mov eax, ecx; add eax, edx
            if mode == "reload_slot_mismatch":
                code += b"\x48\x8b\x4c\x24\x20"                       # mov rcx, [rsp + 0x20]
            else:
                code += b"\x48\x8b\x4c\x24\x28"                       # mov rcx, [rsp + 0x28]
            if mode == "xor_base_mismatch":
                code += b"\x48\x33\xcd"                               # xor rcx, rbp
            else:
                code += b"\x48\x33\xcc"                               # xor rcx, rsp
            code += b"\xe8" + rel32(cur(), 5, check_target)           # call check_target
            code += b"\x48\x83\xc4\x38\xc3"                           # add rsp, 0x38; ret
            return bytes(code)

        def build_two_exit(check_second):
            code = bytearray()
            cur = lambda: func_va + len(code)
            code += b"\x48\x83\xec\x38"                               # sub rsp, 0x38
            code += b"\x48\x8b\x05" + rel32(cur(), 7, cookie_va)      # mov rax, [rip + cookie_va]
            code += b"\x48\x33\xc4"                                   # xor rax, rsp
            code += b"\x48\x89\x44\x24\x28"                           # mov [rsp + 0x28], rax
            code += b"\x85\xc9"                                       # test ecx, ecx
            jle_pos = len(code)
            code += b"\x7e\x00"                                       # jle L_alt
            code += b"\x8b\xc1\x83\xc0\x01"                           # mov eax, ecx; add eax, 1
            code += b"\x48\x8b\x4c\x24\x28\x48\x33\xcc"               # mov rcx, [rsp+0x28]; xor rcx, rsp
            code += b"\xe8" + rel32(cur(), 5, helper_va)              # call helper_va
            code += b"\x48\x83\xc4\x38\xc3"                           # add rsp, 0x38; ret
            code[jle_pos + 1] = len(code) - (jle_pos + 2)
            code += b"\x8b\xc2\x83\xe8\x01"                           # mov eax, edx; sub eax, 1
            if check_second:
                code += b"\x48\x8b\x4c\x24\x28\x48\x33\xcc"           # mov rcx, [rsp+0x28]; xor rcx, rsp
                code += b"\xe8" + rel32(cur(), 5, helper_va)          # call helper_va
            code += b"\x48\x83\xc4\x38\xc3"                           # add rsp, 0x38; ret
            return bytes(code)

        h1916 = make_helper(helper_va, cookie_va, fail_va, "19.16")
        h_diff_va = make_helper(helper_va, cookie_va + 8, fail_va, "19.29")
        non_crt_bytes = b"\x53\x48\x83\xec\x20\x8b\xc1\x48\x83\xc4\x20\x5b\xc3"

        # 2. Complete 1-exit & 2-exit positive controls (using 19.16 bnd helper) + nogs opt-out + frame upper bound
        fn1 = build_one_exit(helper_va, "clean", frame_lea=True)
        img1 = _CodeMapImg({func_va: fn1, helper_va: h1916})
        cpp1, lf1 = lift2il64.unit(img1, func_va, len(fn1))
        self.assertEqual(len(lf1.gs_insns), 6)
        self.assertEqual(lf1.gs_cookie_fo, -0x10)
        self.assertEqual(lf1.frame_region, (-0x28, -0x10))
        self.assertIn("int FUN_180001000(", cpp1)
        self.assertNotIn("v_u_rsp", cpp1)
        self.assertNotIn("FUN_180001800", cpp1)
        self.assertIn("struct { __int64 q[3]; } lframe;", cpp1)
        # nogs opt-out preserves unstripped behavior
        cpp1_nogs, lf1_nogs = lift2il64.unit(img1, func_va, len(fn1), {"nogs": 1})
        self.assertEqual(lf1_nogs.gs_insns, set())
        self.assertIsNone(lf1_nogs.gs_cookie_fo)
        self.assertIn("void FUN_180001000(", cpp1_nogs)
        self.assertIn("v_u_rsp", cpp1_nogs)

        fn2 = build_two_exit(check_second=True)
        img2 = _CodeMapImg({func_va: fn2, helper_va: h1916})
        cpp2, lf2 = lift2il64.unit(img2, func_va, len(fn2))
        self.assertEqual(len(lf2.gs_insns), 9)
        self.assertIn("int FUN_180001000(", cpp2)
        self.assertNotIn("v_u_rsp", cpp2)

        # 3. Every near-miss must fail closed (gs_insns empty, gs_cookie_fo None)
        nearmisses = [
            ("reload_slot_mismatch", build_one_exit(helper_va, "reload_slot_mismatch"), {helper_va: h1916}),
            ("non_crt_target", build_one_exit(non_crt_va, "clean"), {non_crt_va: non_crt_bytes}),
            ("helper_diff_global_va", build_one_exit(helper_va, "clean"), {helper_va: h_diff_va}),
            ("partial_exit_coverage", build_two_exit(check_second=False), {helper_va: h1916}),
            ("extra_reg_use", build_one_exit(helper_va, "extra_reg_use"), {helper_va: h1916}),
            ("extra_slot_read", build_one_exit(helper_va, "extra_slot_read"), {helper_va: h1916}),
            ("overlap_slot_write", build_one_exit(helper_va, "overlap_slot_write"), {helper_va: h1916}),
            ("lea_cookie_slot", build_one_exit(helper_va, "lea_cookie_slot"), {helper_va: h1916}),
            ("xor_base_mismatch", build_one_exit(helper_va, "xor_base_mismatch"), {helper_va: h1916}),
        ]
        for label, fbytes, extra in nearmisses:
            with self.subTest(nearmiss=label):
                chunks = {func_va: fbytes}
                chunks.update(extra)
                nm_img = _CodeMapImg(chunks)
                _, nm_lf = lift2il64.unit(nm_img, func_va, len(fbytes))
                self.assertEqual(nm_lf.gs_insns, set(), label)
                self.assertIsNone(nm_lf.gs_cookie_fo, label)

    def test_lift2il64_per_image_eh_cache_isolation(self):
        import struct
        import ehinfo64
        import lift2il64

        shared_va = 0x180001040
        base = 0x180000000
        # Build a minimal FH4 image buffer for shared_va -> 1 unwind state, 0 tries
        buf = bytearray(0x2000)
        # UNWIND_INFO at 0x100: ver=1, flags=3 (EHANDLER|UHANDLER), prolog=4, ncodes=1 (ALLOC_SMALL 0x28), fr=0
        buf[0x100:0x108] = bytes([0x19, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00])
        struct.pack_into("<II", buf, 0x108, 0x180, 0x200)
        # FuncInfo4 at 0x200: hdr=0x28 (UnwindMap|EHs), um=0x220, ip=0x240
        buf[0x200] = 0x28
        struct.pack_into("<II", buf, 0x201, 0x220, 0x240)
        # UnwindMap4 at 0x220: count=1 (0x02), entry 0: nxt=(0<<2)|1=1 (0x02), act=0x1020, obj=0x38 (0x70)
        buf[0x220:0x227] = bytes([0x02, 0x02]) + struct.pack("<i", 0x1020) + bytes([0x70])
        # IP2State4 at 0x240: count=1 (0x02), delta=0x10 (0x20), st=0 (0x02)
        buf[0x240:0x243] = bytes([0x02, 0x20, 0x02])
        # Function code at 0x1040: `ret` (0xc3)
        buf[0x1040] = 0xC3

        class _Img:
            class _Opt:
                SizeOfImage = len(buf)
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, has_eh):
                self.base = base
                self._d = bytes(buf)
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
                self._ehinfo_pdata = {shared_va: (shared_va + 1, base + 0x100)} if has_eh else {}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n] if 0 <= off < len(self._d) else b""

        class _SlottedImg:
            __slots__ = ("base", "_d", "pe", "_ehinfo_pdata")
            def __init__(self, has_eh):
                self.base = base
                self._d = bytes(buf)
                self.pe = _Img._Pe()
                self.pe.OPTIONAL_HEADER = _Img._Opt()
                self._ehinfo_pdata = {shared_va: (shared_va + 1, base + 0x100)} if has_eh else {}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n] if 0 <= off < len(self._d) else b""

        def _check_lifter(img):
            lf = object.__new__(lift2il64.Lifter)
            lf.img = img
            lf.va = shared_va
            return lf.is_eh()

        self.assertFalse(hasattr(lift2il64, "_EH"))

        # Order A: EH image first, then non-EH image at the exact same VA 0x180001040
        img_eh_a, img_plain_a = _Img(True), _Img(False)
        self.assertTrue(_check_lifter(img_eh_a))
        self.assertFalse(_check_lifter(img_plain_a))
        self.assertIsNotNone(lift2il64._cached_eh_info(img_eh_a, shared_va))
        self.assertIsNone(lift2il64._cached_eh_info(img_plain_a, shared_va))

        # Order B: non-EH image first, then EH image at the exact same VA 0x180001040
        img_plain_b, img_eh_b = _Img(False), _Img(True)
        self.assertFalse(_check_lifter(img_plain_b))
        self.assertTrue(_check_lifter(img_eh_b))
        self.assertIsNone(lift2il64._cached_eh_info(img_plain_b, shared_va))
        self.assertIsNotNone(lift2il64._cached_eh_info(img_eh_b, shared_va))
        self.assertIn(shared_va, img_eh_b._is_eh_cache)
        self.assertIn(shared_va, img_eh_b._eh_info_cache)

        # __slots__-restricted read-only Image stays safe without AttributeError
        slotted_eh, slotted_plain = _SlottedImg(True), _SlottedImg(False)
        self.assertTrue(_check_lifter(slotted_eh))
        self.assertFalse(_check_lifter(slotted_plain))
        self.assertIsNotNone(lift2il64._cached_eh_info(slotted_eh, shared_va))
        self.assertIsNone(lift2il64._cached_eh_info(slotted_plain, shared_va))

    def test_lift2il64_rebuild_eh_raii_scopes_and_fail_closed_guards(self):
        import types
        import lift2il64

        class _FakeInsn:
            def __init__(self, address):
                self.address = address

        def make_lf(va, eh_info, frame_region=None, gs_cookie_fo=None, eh_help=None, saves=None, spilled=None,
                    size=0x120, ins_offs=None, call_vas=None, opts=None, leaf_cache=None, pe_img=None):
            if pe_img is not None:
                img = pe_img
            else:
                class _FakeImg:
                    pass
                img = _FakeImg()
            img._eh_info_cache = {va: eh_info}
            img._is_eh_cache = {va: eh_info is not None}
            if leaf_cache is not None:
                img._eh_leaf_cache = dict(leaf_cache)
            lf = object.__new__(lift2il64.Lifter)
            lf.img = img
            lf.va = va
            lf.size = size
            offs = sorted(set(ins_offs or [0]))
            lf.ins = [_FakeInsn(va + o) for o in offs]
            lf.eh_call_vas = list(call_vas) if call_vas is not None else []
            lf.frame_region = frame_region
            lf.gs_cookie_fo = gs_cookie_fo
            lf.eh_help = eh_help
            lf.saves = dict(saves or {})
            lf.spilled = set(spilled or ())
            lf.opts = dict(opts or {})
            return lf

        def make_exec_img(code_map, base=0x180000000, sec_rva=0x1000, sec_size=0x1000, pdata_map=None, unwind_map=None):
            buf = bytearray(b"\x90" * sec_size)
            for cva, raw in code_map.items():
                off = (cva - base) - sec_rva
                buf[off:off + len(raw)] = raw
            sec = types.SimpleNamespace(
                VirtualAddress=sec_rva,
                Misc_VirtualSize=sec_size,
                SizeOfRawData=sec_size,
                Characteristics=0x60000020,
            )
            pe = types.SimpleNamespace(sections=[sec])

            class _ExecImg:
                def __init__(self):
                    self.base = base
                    self.pe = pe
                    self._buf = bytes(buf)
                    self._pdata = dict(pdata_map or {})
                    self._unwind = dict(unwind_map or {})

                def read(self, addr, n):
                    rel = (addr - self.base) - sec_rva
                    if rel < 0 or rel + n > len(self._buf):
                        raise ValueError("oob")
                    return self._buf[rel:rel + n]

            return _ExecImg()

        # 1. Single argval RAII object (FH3 schema, unwind_help != 0, states=1, tries=[])
        va1 = 0x180001180
        calls1 = [(0x180001000, va1 + 0x20), (0x1800011d0, va1 + 0x38), (0x180001020, va1 + 0x50)]
        ins1 = [0x00, 0x20, 0x25, 0x38, 0x40, 0x50, 0x55]
        info_single_fh3 = {
            "va": va1, "fh": 3, "magic": 0x19930522, "max_state": 1, "unwind_help": -40,
            "frame": {"pushes": ["rdi"], "alloc": 0x30, "total": 0x38, "fpreg": None},
            "states": [{"state": 0, "to": -1, "action": 0x180001900,
                        "cleanup": {"calls": [{"target": 0x180001020, "via": "jmp", "rcx": ("argval", 1)}], "raw": []}}],
            "tries": [], "ip2state": [(va1 + 0x00, -1), (va1 + 0x25, 0), (va1 + 0x50, -1)],
        }
        src_single = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001020(__int64);",
            "int FUN_1800011d0(int, int);",
            "",
            "int FUN_180001180(int a0)",
            "{",
            "    unsigned int v1002;",
            "    __int64 v1004;",
            "    int v_lh1_4;",
            "    unsigned int v1024;",
            "    int v_lh1;",
            "    unsigned int v1034;",
            "    __int64 v1035;",
            "    v1002 = (unsigned int)((unsigned int)(a0));",
            "    v1004 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001000((__int64)(v1004), (int)((int)(v1002)));",
            "    v1024 = (int)FUN_1800011d0((int)((int)(v1002)), (int)(v_lh1_4));",
            "    v_lh1_4 = (int)(v_lh1_4 + (int)(v1024));",
            "    v1034 = (unsigned int)(v_lh1 + v1024);",
            "    v1035 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001020((__int64)(v1035));",
            "    return (int)((int)(v1034));",
            "}",
            "",
        ])
        lf1 = make_lf(va1, info_single_fh3, eh_help=-40, size=0x70, ins_offs=ins1, call_vas=calls1,
                      leaf_cache={0x180001020: (True, "provably_nothrow_leaf")})
        out1, ok1 = lift2il64.rebuild_eh_raii_scopes(src_single, lf1)
        out1 = lift2il64.drop_unused_decls(out1, va1)
        self.assertTrue(ok1)
        self.assertEqual(lf1.eh_raii_reason, "applied")
        self.assertIn("struct EhObj0_FUN_180001020 { __int64 _f0; EhObj0_FUN_180001020(int p0) { FUN_180001000((__int64)this, p0); } ~EhObj0_FUN_180001020(); };", out1)
        self.assertIn("    EhObj0_FUN_180001020 eh0((int)((int)(v1002)));", out1)
        self.assertNotIn("catch (...)", out1)
        self.assertNotIn("void FUN_180001020", out1)
        self.assertNotIn("v_lh1", out1)
        self.assertNotIn("v1004", out1)
        self.assertNotIn("v1035", out1)
        self.assertNotIn("[1]", out1)  # non-array scalar field

        # 2. Two nested frame RAII objects + rebased non-EH lframe (FH4 schema, unwind_help=0, /GS cookie)
        va2 = 0x180001040
        calls2 = [
            (0x180001000, va2 + 0x20),  # ctor0
            (0x1800011d0, va2 + 0x30),  # leaf call compressed under state -1
            (0x1800011c0, va2 + 0x44),  # work1 under state 0
            (0x180001010, va2 + 0x58),  # ctor1 under state 0
            (0x1800011c0, va2 + 0x6c),  # work2 under state 1
            (0x180001030, va2 + 0x80),  # dtor1
            (0x180001020, va2 + 0x94),  # dtor0
        ]
        ins2 = [0x00, 0x20, 0x25, 0x30, 0x44, 0x58, 0x5d, 0x6c, 0x74, 0x80, 0x88, 0x94, 0x9c]
        info_two_fh4 = {
            "va": va2, "fh": 4, "magic": 0x28, "max_state": 2, "unwind_help": 0,
            "frame": {"pushes": ["rdi"], "alloc": 0x50, "total": 0x58, "fpreg": None},
            "states": [
                {"state": 0, "to": -1, "action": 0x180001020,
                 "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
                {"state": 1, "to": 0, "action": 0x180001030,
                 "cleanup": {"calls": [{"target": 0x180001030, "via": "fh4-dtor", "rcx": ("frame", 40)}], "raw": []}},
            ],
            "tries": [], "ip2state": [(va2 + 0x44, 0), (va2 + 0x6c, 1)],
        }
        src_two_frame = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001010(__int64, int, int);",
            "void FUN_180001020(__int64);",
            "void FUN_180001030(__int64);",
            "int FUN_1800011c0(int, int);",
            "void FUN_1800011d0(__int64, int);",
            "",
            "int FUN_180001040(int a0, int a1)",
            "{",
            "    struct { __int64 q[4]; } lframe;",
            "    __int64 v1010;",
            "    __int64 v1025;",
            "    unsigned int v1046;",
            "    __int64 v1058;",
            "    unsigned int v1079;",
            "    unsigned int v1089;",
            "    __int64 v1090;",
            "    __int64 v1104;",
            "    *(unsigned char*)((char*)((__int64)&lframe) + 16) = (unsigned char)(a0);",
            "    v1010 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1010), (int)(a0));",
            "    v1025 = (__int64)((__int64)&lframe + (__int64)16);",
            "    FUN_1800011d0((__int64)(v1025), (int)(a0));",
            "    v1046 = (int)FUN_1800011c0((int)(*(signed char*)((char*)((__int64)&lframe) + 16)), (int)10);",
            "    if ((int)(v1046) > (int)0) {",
            "        v1058 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001010((__int64)(v1058), (int)(a1), (int)(v1046));",
            "        v1079 = (int)FUN_1800011c0((int)(a1), (int)(*(int*)((char*)((__int64)&lframe) + 12)));",
            "        *(int*)((char*)((__int64)&lframe) + 4) ^= (int)(v1079);",
            "        v1089 = (unsigned int)(*(int*)((char*)((__int64)&lframe) + 8) + v1079);",
            "        v1090 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001030((__int64)(v1090));",
            "    } else {",
            "        v1089 = (unsigned int)(v1046 - (unsigned int)*(int*)((char*)((__int64)&lframe) + 4));",
            "    }",
            "    v1104 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1104));",
            "    return (int)((int)(v1089));",
            "}",
            "",
        ])
        lf2 = make_lf(va2, info_two_fh4, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                      size=0xb0, ins_offs=ins2, call_vas=calls2,
                      leaf_cache={
                          0x1800011d0: (True, "provably_nothrow_leaf"),
                          0x180001020: (True, "provably_nothrow_leaf"),
                          0x180001030: (True, "provably_nothrow_cfg_one_tail"),
                      })
        out2, ok2 = lift2il64.rebuild_eh_raii_scopes(src_two_frame, lf2)
        out2 = lift2il64.drop_unused_decls(out2, va2)
        self.assertTrue(ok2)
        self.assertEqual(lf2.eh_raii_reason, "applied")
        self.assertIn("struct { __int64 q[2]; } lframe;", out2)
        self.assertIn("struct EhObj0_FUN_180001020 { __int64 _f0;", out2)
        self.assertIn("struct EhObj1_FUN_180001030 { __int64 _f0;", out2)
        self.assertIn("~EhObj0_FUN_180001020();", out2)
        self.assertIn("~EhObj1_FUN_180001030();", out2)
        self.assertIn("    EhObj0_FUN_180001020 eh0((int)(a0));", out2)
        self.assertIn("        EhObj1_FUN_180001030 eh1((int)(a1), (int)(v1046));", out2)
        self.assertIn("*(unsigned char*)((char*)((__int64)&lframe)) = (unsigned char)(a0);", out2)
        self.assertIn("v1025 = (__int64)((__int64)&lframe);", out2)
        self.assertIn("*(int*)((char*)((__int64)&eh0) + 4) ^= (int)(v1079);", out2)
        self.assertIn("*(int*)((char*)((__int64)&eh1) + 4)", out2)
        self.assertNotIn("catch (...)", out2)
        self.assertNotIn("void FUN_180001020", out2)
        self.assertNotIn("void FUN_180001030", out2)

        # 3. Sequential sibling scopes (reusing the SAME stack slot!) -> wrapped in `{ ... }`
        va3 = 0x180001200
        calls3 = [
            (0x180001000, va3 + 0x10), (0x1800011c0, va3 + 0x20), (0x180001020, va3 + 0x30),
            (0x180001010, va3 + 0x40), (0x1800011c0, va3 + 0x50), (0x180001030, va3 + 0x60),
        ]
        ins3 = [0x00, 0x10, 0x20, 0x30, 0x38, 0x40, 0x50, 0x60, 0x68]
        info_sib = {
            "va": va3, "fh": 4, "magic": 0x28, "max_state": 2, "unwind_help": 0,
            "frame": {"pushes": [], "alloc": 0x30, "total": 0x30, "fpreg": None},
            "states": [
                {"state": 0, "to": -1, "action": 0x180001020,
                 "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
                {"state": 1, "to": -1, "action": 0x180001030,
                 "cleanup": {"calls": [{"target": 0x180001030, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
            ],
            "tries": [], "ip2state": [(va3 + 0x20, 0), (va3 + 0x38, -1), (va3 + 0x50, 1)],
        }
        src_sib = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001010(__int64, int);",
            "void FUN_180001020(__int64);",
            "void FUN_180001030(__int64);",
            "int FUN_1800011c0(int);",
            "",
            "int FUN_180001200(int a0)",
            "{",
            "    struct { __int64 q[1]; } lframe;",
            "    __int64 v1001;",
            "    int v1002;",
            "    __int64 v1003;",
            "    __int64 v1004;",
            "    int v1005;",
            "    __int64 v1006;",
            "    v1001 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1001), (int)(a0));",
            "    v1002 = (int)FUN_1800011c0((int)(*(int*)((char*)((__int64)&lframe))));",
            "    v1003 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1003));",
            "    v1004 = (__int64)((__int64)&lframe);",
            "    FUN_180001010((__int64)(v1004), (int)(v1002));",
            "    v1005 = (int)FUN_1800011c0((int)(*(int*)((char*)((__int64)&lframe) + 4)));",
            "    v1006 = (__int64)((__int64)&lframe);",
            "    FUN_180001030((__int64)(v1006));",
            "    return (int)(v1005);",
            "}",
            "",
        ])
        lf3 = make_lf(va3, info_sib, frame_region=(-16, -8), size=0x80, ins_offs=ins3, call_vas=calls3,
                      leaf_cache={
                          0x180001020: (True, "provably_nothrow_leaf"),
                          0x180001030: (True, "provably_nothrow_leaf"),
                      })
        out3, ok3 = lift2il64.rebuild_eh_raii_scopes(src_sib, lf3)
        out3 = lift2il64.drop_unused_decls(out3, va3)
        self.assertTrue(ok3)
        self.assertEqual(lf3.eh_raii_reason, "applied")
        self.assertNotIn("lframe", out3)  # completely dropped when unused
        self.assertIn("    {\n        EhObj0_FUN_180001020 eh0((int)(a0));", out3)
        self.assertIn("    }\n    EhObj1_FUN_180001030 eh1((int)(v1002));", out3)
        self.assertIn("*(int*)((char*)((__int64)&eh0))", out3)
        self.assertIn("*(int*)((char*)((__int64)&eh1) + 4)", out3)

        # 4. Zero-arg ctor (no Most Vexing Parse!) + unused fields preserved by drop_unused_decls
        va4 = 0x180001240
        calls4 = [(0x180001000, va4 + 0x10), (0x1800011c0, va4 + 0x20), (0x180001020, va4 + 0x30)]
        ins4 = [0x00, 0x10, 0x20, 0x30, 0x38]
        info_0arg = {
            "va": va4, "fh": 4, "magic": 0x28, "max_state": 1, "unwind_help": 0,
            "frame": {"pushes": [], "alloc": 0x28, "total": 0x28, "fpreg": None},
            "states": [{"state": 0, "to": -1, "action": 0x180001020,
                        "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("argval", 1)}], "raw": []}}],
            "tries": [], "ip2state": [(va4 + 0x20, 0)],
        }
        src_0arg = "\n".join([
            "void FUN_180001000(__int64);",
            "void FUN_180001020(__int64);",
            "int FUN_1800011c0(int);",
            "",
            "int FUN_180001240(int a0)",
            "{",
            "    __int64 v1001;",
            "    int v1002;",
            "    __int64 v1003;",
            "    __int64 v_lh1;",
            "    v1001 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001000((__int64)(v1001));",
            "    v1002 = (int)FUN_1800011c0((int)(a0));",
            "    v1003 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001020((__int64)(v1003));",
            "    return (int)(v1002);",
            "}",
            "",
        ])
        lf4 = make_lf(va4, info_0arg, size=0x50, ins_offs=ins4, call_vas=calls4,
                      leaf_cache={0x180001020: (True, "provably_nothrow_leaf")})
        out4, ok4 = lift2il64.rebuild_eh_raii_scopes(src_0arg, lf4)
        out4 = lift2il64.drop_unused_decls(out4, va4)
        self.assertTrue(ok4)
        self.assertEqual(lf4.eh_raii_reason, "applied")
        self.assertIn("EhObj0_FUN_180001020() { FUN_180001000((__int64)this); } ~EhObj0_FUN_180001020();", out4)
        self.assertIn("    EhObj0_FUN_180001020 eh0;", out4)
        self.assertNotIn("eh0()", out4)  # avoid C++ Most Vexing Parse
        # Scalar fields helper produces exact MSVC x64 sizeof without arrays (e.g. 12 B -> 3 ints)
        self.assertEqual(lift2il64._eh_scalar_fields(8), "__int64 _f0;")
        self.assertEqual(lift2il64._eh_scalar_fields(12), "int _f0; int _f1; int _f2;")
        self.assertEqual(lift2il64._eh_scalar_fields(16), "__int64 _f0; __int64 _f1;")

        # 5. Fail-closed structural checks: EVERY invalid/unsupported case returns (text, False) + eh_raii_reason
        def assert_declined(src, lf_case, expected_reason):
            res_text, res_ok = lift2il64.rebuild_eh_raii_scopes(src, lf_case)
            self.assertEqual((res_text, res_ok), (src, False))
            self.assertEqual(lf_case.eh_raii_reason, expected_reason)

        # (a) info is None
        assert_declined(src_single, make_lf(va1, None, size=0x70, ins_offs=ins1, call_vas=calls1), "no_eh_info")
        # (b) tries != []
        bad_tries = dict(info_single_fh3, tries=[{"low": 0, "high": 0, "catch_high": 1, "catches": []}])
        assert_declined(src_single, make_lf(va1, bad_tries, size=0x70, ins_offs=ins1, call_vas=calls1), "has_tries")
        # (c) states == []
        assert_declined(src_single, make_lf(va1, dict(info_single_fh3, states=[]), size=0x70, ins_offs=ins1, call_vas=calls1), "no_states_or_frame")
        # (d) unsupported rcx kind
        bad_rcx = dict(info_single_fh3, states=[{"state": 0, "to": -1, "action": 0x180001900,
                                                 "cleanup": {"calls": [{"target": 0x180001020, "via": "jmp", "rcx": ("framep", 32)}], "raw": []}}])
        assert_declined(src_single, make_lf(va1, bad_rcx, size=0x70, ins_offs=ins1, call_vas=calls1), "invalid_state_table")
        # (e) ancestor/descendant slot collision
        bad_coll = dict(info_sib, states=[
            {"state": 0, "to": -1, "action": 0x180001020,
             "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
            {"state": 1, "to": 0, "action": 0x180001030,
             "cleanup": {"calls": [{"target": 0x180001030, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
        ])
        assert_declined(src_sib, make_lf(va3, bad_coll, frame_region=(-16, -8), size=0x80, ins_offs=ins3, call_vas=calls3), "ancestor_slot_collision")
        # (f) gs_cookie_fo overlap
        lf_gsover = make_lf(va2, info_two_fh4, frame_region=(-56, -24), gs_cookie_fo=-56, size=0xb0, ins_offs=ins2, call_vas=calls2)
        assert_declined(src_two_frame, lf_gsover, "slot_layout_failed")
        # (g) missing normal-path dtor
        src_nodtor = src_single.replace("    FUN_180001020((__int64)(v1035));\n", "")
        assert_declined(src_nodtor, make_lf(va1, info_single_fh3, size=0x70, ins_offs=ins1, call_vas=calls1[:2]), "ctor_dtor_match_failed")
        # (h) out-of-lifetime slot access (read before ctor)
        src_early_use = src_single.replace(
            "    v1004 = (__int64)((__int64)&v_lh1);\n",
            "    v1002 = (unsigned int)(v_lh1);\n    v1004 = (__int64)((__int64)&v_lh1);\n",
        )
        assert_declined(src_early_use, make_lf(va1, info_single_fh3, size=0x70, ins_offs=ins1, call_vas=calls1), "ctor_dtor_match_failed")
        # (i) non-nested interleaved lifetime (ctor0 < ctor1 < dtor0 < dtor1)
        src_interleaved = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001010(__int64, int, int);",
            "void FUN_180001020(__int64);",
            "void FUN_180001030(__int64);",
            "",
            "int FUN_180001040(int a0, int a1)",
            "{",
            "    struct { __int64 q[4]; } lframe;",
            "    __int64 v1010;",
            "    __int64 v1058;",
            "    __int64 v1090;",
            "    __int64 v1104;",
            "    v1010 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1010), (int)(a0));",
            "    v1058 = (__int64)((__int64)&lframe + (__int64)8);",
            "    FUN_180001010((__int64)(v1058), (int)(a1), (int)(a0));",
            "    v1104 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1104));",
            "    v1090 = (__int64)((__int64)&lframe + (__int64)8);",
            "    FUN_180001030((__int64)(v1090));",
            "    return (int)(a0);",
            "}",
            "",
        ])
        assert_declined(src_interleaved, lf2, "lexical_nesting_mismatch")
        # (j) goto crossing EH scope boundary
        src_goto = "\n".join([
            "void FUN_180001000(__int64);",
            "void FUN_180001020(__int64);",
            "int FUN_1800011c0(int);",
            "",
            "int FUN_180001240(int a0)",
            "{",
            "    __int64 v1001;",
            "    int v1002;",
            "    __int64 v1003;",
            "    __int64 v_lh1;",
            "    v1001 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001000((__int64)(v1001));",
            "    if ((int)(a0) == (int)0) {",
            "        goto L_out;",
            "    }",
            "    v1002 = (int)FUN_1800011c0((int)(a0));",
            "    v1003 = (__int64)((__int64)&v_lh1);",
            "    FUN_180001020((__int64)(v1003));",
            "    L_out:;",
            "    return (int)(v1002);",
            "}",
            "",
        ])
        assert_declined(src_goto, make_lf(va4, info_0arg, size=0x50, ins_offs=ins4, call_vas=calls4), "goto_crosses_eh_scope")

        # 5b. Binary-only P2 ip2state lifetime gate & callee-leaf checks
        # (1) empty ip2state declined
        assert_declined(src_single, make_lf(va1, dict(info_single_fh3, ip2state=[]), size=0x70, ins_offs=ins1, call_vas=calls1), "ip2state_empty_or_missing")
        # (2) malformed ip2state: unsorted, out-of-range, invalid state id, mid-instruction offset
        for bad_ip2 in (
            [(va1 + 0x38, 0), (va1 + 0x25, 0)],          # unsorted
            [(va1 + 0x38, 0), (va1 + 0x38, 0)],          # duplicate
            [(va1 + 0x70, 0)],                           # out-of-range (>= va + size)
            [(va1 + 0x38, 2)],                           # invalid state id (>= n_states)
            [(va1 + 0x38, -2)],                          # invalid state id (< -1)
            [(va1 + 0x39, 0)],                           # mid-instruction (not in lf.ins)
        ):
            assert_declined(src_single, make_lf(va1, dict(info_single_fh3, ip2state=bad_ip2), size=0x70, ins_offs=ins1, call_vas=calls1), "ip2state_malformed")
        # (3) boundary mutation: state 1 already active during its own constructor ctor1 (+0x58)
        info_boundary = dict(info_two_fh4, ip2state=[(va2 + 0x44, 0), (va2 + 0x58, 1)])
        assert_declined(
            src_two_frame,
            make_lf(va2, info_boundary, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                    size=0xb0, ins_offs=ins2, call_vas=calls2,
                    leaf_cache={0x1800011d0: (True, "provably_nothrow_leaf")}),
            "ip2state_early_state_at_ctor",
        )
        # (4a) late mutation: transition delayed directly onto dtor1 (+0x80)
        info_late = dict(info_two_fh4, ip2state=[(va2 + 0x44, 0), (va2 + 0x80, 1)])
        assert_declined(
            src_two_frame,
            make_lf(va2, info_late, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                    size=0xb0, ins_offs=ins2, call_vas=calls2,
                    leaf_cache={0x1800011d0: (True, "provably_nothrow_leaf")}),
            "ip2state_explicit_entry_mismatch",
        )
        # (4b) late_between_noncall: transition at non-call +0x74 after work2 (+0x6c) leaves state 1 unwitnessed
        info_late_between = dict(info_two_fh4, ip2state=[(va2 + 0x44, 0), (va2 + 0x74, 1)])
        assert_declined(
            src_two_frame,
            make_lf(va2, info_late_between, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                    size=0xb0, ins_offs=ins2, call_vas=calls2,
                    leaf_cache={0x1800011d0: (True, "provably_nothrow_leaf")}),
            "ip2state_unwitnessed_state",
        )
        # (5) & (6) Real _eh_callee_is_nothrow_leaf PE-byte classification: pure leaf accepted vs opaque non-leaf declined
        import ehinfo64
        # Pure leaf at 0x1800011d0: `mov eax, ecx; add eax, edx; ret` (89 c8 01 d0 c3)
        # Valid mock dtors: direct leaf at 0x180001020 (`ret`) + 1-hop tail forwarder at 0x180001030 (`jmp 0x180001300`)
        dtor_tail_bytes = b"\xe9" + (0x180001300 - 0x180001035).to_bytes(4, "little", signed=True) + b"\xcc"
        valid_dtor_code = {
            0x180001020: bytes.fromhex("c3 cc"),
            0x180001030: dtor_tail_bytes,
            0x180001300: bytes.fromhex("89 c8 c3 cc"),
        }
        img_leaf_ok = make_exec_img({**valid_dtor_code, 0x1800011d0: bytes.fromhex("89 c8 01 d0 c3")})
        # Opaque non-leaf at 0x1800011d0: `call rax; ret` (ff d0 c3)
        img_leaf_bad = make_exec_img({**valid_dtor_code, 0x1800011d0: bytes.fromhex("ff d0 c3")})
        # External tail-jmp (to unmapped/oob) and ud2 and EH-handler .pdata rejections
        img_leaf_tail = make_exec_img({
            0x1800011d0: bytes.fromhex("e9 00 20 00 00"),     # jmp +0x2005 (outside section)
            0x180001200: bytes.fromhex("0f 0b c3"),           # ud2; ret
            0x180001220: bytes.fromhex("89 c8 c3"),           # leaf bytes, but has EH handler in .pdata
        }, pdata_map={0x180001220: (0x180001223, 0x180002000)})
        with mock.patch.object(ehinfo64, "pdata", side_effect=lambda im: getattr(im, "_pdata", {})), \
             mock.patch.object(ehinfo64, "unwind", return_value=(1, 0, [], None, 0, 0x180003000, 0, None)):
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_ok, 0x1800011d0), (True, "provably_nothrow_leaf"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_ok, 0x180001030), (True, "provably_nothrow_cfg_one_tail"))
            self.assertFalse(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_bad, 0x1800011d0)[0])
            self.assertFalse(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_tail, 0x1800011d0)[0])
            self.assertFalse(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_tail, 0x180001200)[0])
            self.assertFalse(lift2il64._eh_callee_is_nothrow_leaf(img_leaf_tail, 0x180001220)[0])
            # __slots__ read-only image stays safe without AttributeError
            class _SlottedLeafImg:
                __slots__ = ("base", "pe")
                def __init__(self):
                    self.base = 0x180000000
                    self.pe = None
            self.assertFalse(lift2il64._eh_callee_is_nothrow_leaf(_SlottedLeafImg(), 0x1800011d0)[0])

            # Benign compressed ip2state across provably-nothrow leaf + leaf/1-hop-tail dtors accepted
            lf_comp_ok = make_lf(va2, info_two_fh4, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                                 size=0xb0, ins_offs=ins2, call_vas=calls2, pe_img=img_leaf_ok)
            _, ok_comp = lift2il64.rebuild_eh_raii_scopes(src_two_frame, lf_comp_ok)
            self.assertTrue(ok_comp)
            self.assertEqual(lf_comp_ok.eh_raii_reason, "applied")
            self.assertEqual(lf_comp_ok.eh_raii_detail, "")

            # Opaque non-leaf compressed call declined with ip2state_opaque_callee_mismatch
            lf_comp_bad = make_lf(va2, info_two_fh4, frame_region=(-56, -24), gs_cookie_fo=-24, saves={24: "rbx"},
                                  size=0xb0, ins_offs=ins2, call_vas=calls2, pe_img=img_leaf_bad)
            assert_declined(src_two_frame, lf_comp_bad, "ip2state_opaque_callee_mismatch")
            self.assertEqual(lf_comp_bad.eh_raii_detail, "opaque_nonleaf_call")

        # (7) after_inner: valid post-inner state-0 accepted; dropped post-inner state-0 declined via anchored callee
        src_after_inner = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001010(__int64, int, int);",
            "void FUN_180001020(__int64);",
            "void FUN_180001030(__int64);",
            "int FUN_1800011c0(int, int);",
            "",
            "int FUN_180001040(int a0, int a1)",
            "{",
            "    struct { __int64 q[2]; } lframe;",
            "    __int64 v1010;",
            "    unsigned int v1046;",
            "    __int64 v1058;",
            "    unsigned int v1079;",
            "    __int64 v1090;",
            "    unsigned int v1095;",
            "    __int64 v1104;",
            "    v1010 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1010), (int)(a0));",
            "    v1046 = (int)FUN_1800011c0((int)(a0), (int)10);",
            "    if ((int)(v1046) > (int)0) {",
            "        v1058 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001010((__int64)(v1058), (int)(a1), (int)(v1046));",
            "        v1079 = (int)FUN_1800011c0((int)(a1), (int)(v1046));",
            "        v1090 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001030((__int64)(v1090));",
            "    }",
            "    v1095 = (int)FUN_1800011c0((int)(v1046), (int)1);",
            "    v1104 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1104));",
            "    return (int)((int)(v1095));",
            "}",
            "",
        ])
        calls_ai = [
            (0x180001000, va2 + 0x20),
            (0x1800011c0, va2 + 0x38),
            (0x180001010, va2 + 0x50),
            (0x1800011c0, va2 + 0x64),
            (0x180001030, va2 + 0x78),
            (0x1800011c0, va2 + 0x88),  # post-inner sample#3 (same callee 0x1800011c0)
            (0x180001020, va2 + 0x9c),
        ]
        ins_ai = [0x00, 0x20, 0x38, 0x50, 0x64, 0x78, 0x88, 0x9c]
        info_ai_ok = dict(info_two_fh4, ip2state=[(va2 + 0x38, 0), (va2 + 0x64, 1), (va2 + 0x88, 0)])
        lf_ai_ok = make_lf(va2, info_ai_ok, frame_region=(-56, -40), size=0xb0, ins_offs=ins_ai, call_vas=calls_ai,
                           leaf_cache={
                               0x180001020: (True, "provably_nothrow_leaf"),
                               0x180001030: (True, "provably_nothrow_leaf"),
                           })
        _, ok_ai = lift2il64.rebuild_eh_raii_scopes(src_after_inner, lf_ai_ok)
        self.assertTrue(ok_ai)
        self.assertEqual(lf_ai_ok.eh_raii_reason, "applied")
        # Dropping (va2 + 0x88, 0) leaves sample#3 inheriting state 1 -> rejected as anchored callee mismatch
        info_ai_drop = dict(info_two_fh4, ip2state=[(va2 + 0x38, 0), (va2 + 0x64, 1)])
        lf_ai_drop = make_lf(va2, info_ai_drop, frame_region=(-56, -40), size=0xb0, ins_offs=ins_ai, call_vas=calls_ai,
                             leaf_cache={
                                 0x1800011c0: (True, "provably_nothrow_leaf"),
                                 0x180001020: (True, "provably_nothrow_leaf"),
                                 0x180001030: (True, "provably_nothrow_leaf"),
                             })
        assert_declined(src_after_inner, lf_ai_drop, "ip2state_anchored_callee_mismatch")

        # (8) same_type: repeated dtor target 0x180001020 disambiguated by distinct receiver slots accepted
        info_same_type = dict(info_two_fh4, states=[
            {"state": 0, "to": -1, "action": 0x180001020,
             "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
            {"state": 1, "to": 0, "action": 0x180001020,
             "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 40)}], "raw": []}},
        ], ip2state=[(va2 + 0x38, 0), (va2 + 0x64, 1)])
        src_same_type = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001020(__int64);",
            "int FUN_1800011c0(int, int);",
            "",
            "int FUN_180001040(int a0, int a1)",
            "{",
            "    struct { __int64 q[2]; } lframe;",
            "    __int64 v1010;",
            "    unsigned int v1046;",
            "    __int64 v1058;",
            "    unsigned int v1079;",
            "    __int64 v1090;",
            "    __int64 v1104;",
            "    v1010 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1010), (int)(a0));",
            "    v1046 = (int)FUN_1800011c0((int)(a0), (int)10);",
            "    if ((int)(v1046) > (int)0) {",
            "        v1058 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001000((__int64)(v1058), (int)(a1));",
            "        v1079 = (int)FUN_1800011c0((int)(a1), (int)(v1046));",
            "        v1090 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001020((__int64)(v1090));",
            "    }",
            "    v1104 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1104));",
            "    return (int)((int)(v1046));",
            "}",
            "",
        ])
        calls_st = [
            (0x180001000, va2 + 0x20),
            (0x1800011c0, va2 + 0x38),
            (0x180001000, va2 + 0x50),
            (0x1800011c0, va2 + 0x64),
            (0x180001020, va2 + 0x78),
            (0x180001020, va2 + 0x90),
        ]
        ins_st = [0x00, 0x20, 0x38, 0x50, 0x64, 0x78, 0x90]
        lf_st = make_lf(va2, info_same_type, frame_region=(-56, -40), size=0xb0, ins_offs=ins_st, call_vas=calls_st,
                        leaf_cache={0x180001020: (True, "provably_nothrow_leaf")})
        out_st, ok_st = lift2il64.rebuild_eh_raii_scopes(src_same_type, lf_st)
        self.assertTrue(ok_st)
        self.assertEqual(lf_st.eh_raii_reason, "applied")
        self.assertIn("EhObj0_FUN_180001020 eh0", out_st)
        self.assertIn("EhObj1_FUN_180001020 eh1", out_st)

        # (9) call_reordering_opt_active + call provenance mismatch declined
        for bad_opt in (
            {"layout": "dupret"},
            {"layout": "elseswap"},
            {"earlyret": 1},
            {"tailblock": 1},
            {"joinrel": 1},
        ):
            assert_declined(
                src_single,
                make_lf(va1, info_single_fh3, eh_help=-40, size=0x70, ins_offs=ins1, call_vas=calls1, opts=bad_opt),
                "call_reordering_opt_active",
            )
        # Missing/indirect call provenance declined
        assert_declined(
            src_single,
            make_lf(va1, info_single_fh3, eh_help=-40, size=0x70, ins_offs=ins1, call_vas=calls1[:-1]),
            "call_provenance_mismatch",
        )
        assert_declined(
            src_single,
            make_lf(va1, info_single_fh3, eh_help=-40, size=0x70, ins_offs=ins1, call_vas=[(None, va1 + 0x20)] + calls1[1:]),
            "call_provenance_mismatch",
        )

        # 6. variants() guard & noehraii=1 / eh=try opt-out reason codes
        class _StubLifter:
            def __init__(self, applied):
                self.eh_help = -40
                self.eh_raii_applied = applied
                self.ret_reg = None
                self.frame_region = None
                self.ret_ambiguous = False
                self.ret_xmm_alt = False
                self.ret_both = False
                self.ret_byte = False
                self.ret_word = False
                self.ins = []
            def byte_webs(self, _n=1):
                return []

        fake_raii = "struct EhObj0_FUN_180001020 { __int64 _f0; ~EhObj0_FUN_180001020(); };\nvoid FUN_180001000(void)\n{\n    EhObj0_FUN_180001020 eh0;\n}\n"
        with mock.patch.object(lift2il64, "unit", side_effect=lambda img, va, sz, o=None: (fake_raii, _StubLifter(True))):
            vs_ok = lift2il64.variants(object(), 0x180001000, 16)
            self.assertEqual(vs_ok[0], ({}, fake_raii))
            self.assertFalse(any("eh" in o for o, _ in vs_ok))

        fake_plain = "void FUN_180001000(void)\n{\n    return;\n}\n"
        with mock.patch.object(lift2il64, "unit", side_effect=lambda img, va, sz, o=None: (
            fake_plain if not (o or {}).get("eh") else fake_plain.replace("return;", "try { return; } catch (...) { throw; }"),
            _StubLifter(False),
        )):
            vs_fb = lift2il64.variants(object(), 0x180001000, 16)
            self.assertTrue(any(o.get("eh") == "try" for o, _ in vs_fb))

        # noehraii=1 and eh="try" opt-outs skip rebuild_eh_raii_scopes and set eh_raii_reason
        code_ret = bytes.fromhex("c3")
        img_opt, va_opt, sz_opt = self._mem_img(code_ret)
        img_opt._eh_info_cache = {va_opt: info_single_fh3}
        with mock.patch.object(lift2il64, "rebuild_eh_raii_scopes", wraps=lift2il64.rebuild_eh_raii_scopes) as spy:
            _, lf_no = lift2il64.unit(img_opt, va_opt, sz_opt, {"noehraii": 1})
            self.assertFalse(lf_no.eh_raii_applied)
            self.assertEqual(lf_no.eh_raii_reason, "disabled_noehraii")
            self.assertEqual(lf_no.eh_raii_detail, "")
            self.assertEqual(lf_no.eh_raii_dtor_specs, [])
            _, lf_wrap = lift2il64.unit(img_opt, va_opt, sz_opt, {"eh": "try"})
            self.assertFalse(lf_wrap.eh_raii_applied)
            self.assertEqual(lf_wrap.eh_raii_reason, "eh_wrap_selected")
            self.assertEqual(lf_wrap.eh_raii_detail, "")
            self.assertEqual(lf_wrap.eh_raii_dtor_specs, [])
            spy.assert_not_called()

    def test_lift2il64_eh_cfg_nothrow_verifier_edge_cases(self):
        import struct
        import types
        import ehinfo64
        import lift2il64

        base = 0x180000000
        sec_rva = 0x1000
        sec_size = 0x4000

        def rel32_jmp(src_va, dst_va):
            return b"\xe9" + struct.pack("<i", dst_va - (src_va + 5))

        def rel32_je(src_va, dst_va):
            return b"\x0f\x84" + struct.pack("<i", dst_va - (src_va + 6))

        def make_img(code_map, pdata_map=None, unwind_map=None, fill=0xCC, slotted=False):
            buf = bytearray(bytes([fill]) * sec_size)
            for cva, raw in code_map.items():
                off = (cva - base) - sec_rva
                buf[off:off + len(raw)] = raw
            sec = types.SimpleNamespace(
                VirtualAddress=sec_rva,
                Misc_VirtualSize=sec_size,
                SizeOfRawData=sec_size,
                Characteristics=0x60000020,
            )
            pe = types.SimpleNamespace(sections=[sec])
            pd = dict(pdata_map or {})
            uw = dict(unwind_map or {})
            raw_bytes = bytes(buf)

            if slotted:
                class _SlottedExecImg:
                    __slots__ = ("base", "pe", "_buf", "_pdata", "_unwind")
                    def __init__(self):
                        self.base = base
                        self.pe = pe
                        self._buf = raw_bytes
                        self._pdata = pd
                        self._unwind = uw
                    def read(self, addr, n):
                        rel = (addr - self.base) - sec_rva
                        if rel < 0 or rel + n > len(self._buf):
                            raise ValueError("oob")
                        return self._buf[rel:rel + n]
                return _SlottedExecImg()

            class _ExecImg:
                def __init__(self):
                    self.base = base
                    self.pe = pe
                    self._buf = raw_bytes
                    self._pdata = pd
                    self._unwind = uw
                def read(self, addr, n):
                    rel = (addr - self.base) - sec_rva
                    if rel < 0 or rel + n > len(self._buf):
                        raise ValueError("oob")
                    return self._buf[rel:rel + n]
            return _ExecImg()

        def fake_unwind(im, uva):
            return im._unwind[uva]

        with mock.patch.object(ehinfo64, "pdata", side_effect=lambda im: getattr(im, "_pdata", {})), \
             mock.patch.object(ehinfo64, "unwind", side_effect=fake_unwind):
            # 1. branch_to_ret_end_throw (exact ?skipped@ R4 bug) vs branch_to_ret_end_leaf
            # 0x1100: test ecx, ecx (85 c9); je +0x03 -> 0x1107 (74 03); xor eax, eax (31 c0); ret (c3) [ret_end == 0x1107]
            # 0x1107: mov eax, ecx (89 c8); jmp 0x1140 (notify throwing fn)
            fn_throw = base + 0x1100
            notify_va = base + 0x1140
            code_throw = bytes.fromhex("85 c9 74 03 31 c0 c3 89 c8") + rel32_jmp(fn_throw + 9, notify_va)
            img1 = make_img(
                {fn_throw: code_throw, notify_va: bytes.fromhex("ff d0 c3")},
                pdata_map={notify_va: (notify_va + 3, base + 0x3000)},
                unwind_map={base + 0x3000: (0, 0, [], None, 0, None, 0, None)},
            )
            self.assertEqual(
                lift2il64._eh_callee_is_nothrow_leaf(img1, fn_throw),
                (False, "opaque_tail_target_opaque_nonleaf_call"),
            )

            fn_leaf_br = base + 0x1180
            code_leaf_br = bytes.fromhex("85 c9 74 03 31 c0 c3 89 c8 c3")
            img1b = make_img({fn_leaf_br: code_leaf_br})
            self.assertEqual(
                lift2il64._eh_callee_is_nothrow_leaf(img1b, fn_leaf_br),
                (True, "provably_nothrow_leaf"),
            )

            # 2. unreferenced_adjacent_code after ret + rep ret prefix + unreachable 0xCC padding
            fn_adj = base + 0x1200
            fn_repret = base + 0x1220
            img2 = make_img({
                fn_adj: bytes.fromhex("89 c8 c3 ff d0 0f 0b cc cc"),
                fn_repret: bytes.fromhex("f3 c3 cc cc"),
            })
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img2, fn_adj), (True, "provably_nothrow_leaf"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img2, fn_repret), (True, "provably_nothrow_leaf"))

            # 3. loop cycle with ret vs pure infinite loop (no exit)
            # loop: test ecx, ecx; jz +4 (ret); dec ecx; jnz -4; ret
            fn_loop_ok = base + 0x1240
            fn_inf_loop = base + 0x1260
            img3 = make_img({
                fn_loop_ok: bytes.fromhex("85 c9 74 04 ff c9 75 fc c3"),
                fn_inf_loop: bytes.fromhex("eb fe"),  # jmp self
            })
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img3, fn_loop_ok), (True, "provably_nothrow_leaf"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img3, fn_inf_loop), (False, "opaque_no_ret"))

            # 4. indirect jmp (reg & rip-mem), external jcc, indirect jcc
            fn_ind_reg = base + 0x1280
            fn_ind_mem = base + 0x1290
            fn_ext_jcc = base + 0x12a0
            img4 = make_img({
                fn_ind_reg: bytes.fromhex("ff e0"),                      # jmp rax
                fn_ind_mem: bytes.fromhex("ff 25 00 00 00 00"),          # jmp qword ptr [rip]
                fn_ext_jcc: bytes.fromhex("85 c9") + rel32_je(fn_ext_jcc + 2, base + 0x2000) + b"\xc3",
            })
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img4, fn_ind_reg), (False, "opaque_indirect_jmp"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img4, fn_ind_mem), (False, "opaque_indirect_jmp"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img4, fn_ext_jcc), (False, "opaque_external_jcc"))

            # Indirect jcc via mocked Capstone insn with empty/non-IMM operand
            fn_ind_jcc = base + 0x12c0
            img4_jcc = make_img({fn_ind_jcc: bytes.fromhex("74 00 c3")})
            fake_ins = types.SimpleNamespace(address=fn_ind_jcc, size=2, mnemonic="je", operands=[])
            with mock.patch.object(lift2il64.capstone.Cs, "disasm", return_value=iter([fake_ins])):
                self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img4_jcc, fn_ind_jcc), (False, "opaque_indirect_jcc"))

            # 5. reachable int3 vs unreachable 0xCC padding
            fn_rint3 = base + 0x1300
            img5 = make_img({fn_rint3: bytes.fromhex("85 c9 74 01 c3 cc")})
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img5, fn_rint3), (False, "opaque_int3"))

            # 6. mid-.pdata entry, .pdata with EH handler, .pdata with chained unwind, clip at next_pdata_begin
            fn_pd_base = base + 0x1400
            fn_pd_eh = base + 0x1420
            fn_pd_chain = base + 0x1440
            fn_before_pd = base + 0x13f8
            img6 = make_img(
                {
                    fn_before_pd: bytes.fromhex("90 90 90 90 90 90 90 90"),  # falls into fn_pd_base
                    fn_pd_base: bytes.fromhex("90 90 89 c8 c3"),
                    fn_pd_eh: bytes.fromhex("89 c8 c3"),
                    fn_pd_chain: bytes.fromhex("89 c8 c3"),
                },
                pdata_map={
                    fn_pd_base: (fn_pd_base + 5, base + 0x3100),
                    fn_pd_eh: (fn_pd_eh + 3, base + 0x3110),
                    fn_pd_chain: (fn_pd_chain + 3, base + 0x3120),
                },
                unwind_map={
                    base + 0x3100: (0, 0, [], None, 0, None, 0, None),
                    base + 0x3110: (1, 0, [], None, 0, base + 0x3500, 0, None),
                    base + 0x3120: (4, 0, [], None, 0, None, 0, (fn_pd_base, fn_pd_base + 5, base + 0x3100)),
                },
            )
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img6, fn_pd_base), (True, "provably_nothrow_leaf"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img6, fn_pd_base + 2), (False, "opaque_mid_pdata_entry"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img6, fn_pd_eh), (False, "opaque_has_eh_handler"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img6, fn_pd_chain), (False, "opaque_chained_unwind"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img6, fn_before_pd), (False, "opaque_fallthrough_out_of_bounds"))

            # 7. 1-hop tail-to-leaf, 1-hop tail-to-throw, 2-hop tail chain, tail cycle, tail-to-mid-.pdata
            leaf_dst = base + 0x1600
            throw_dst = base + 0x1620
            hop1_leaf = base + 0x1500
            hop1_throw = base + 0x1520
            hop2_a = base + 0x1540
            hop2_b = base + 0x1560
            cyc_a = base + 0x1580
            cyc_b = base + 0x15a0
            tail_mid = base + 0x15c0
            mid_pd_fn = base + 0x1640
            img7 = make_img(
                {
                    leaf_dst: bytes.fromhex("89 c8 c3"),
                    throw_dst: bytes.fromhex("ff d0 c3"),
                    hop1_leaf: bytes.fromhex("89 ca") + rel32_jmp(hop1_leaf + 2, leaf_dst),
                    hop1_throw: bytes.fromhex("89 ca") + rel32_jmp(hop1_throw + 2, throw_dst),
                    hop2_a: rel32_jmp(hop2_a, hop2_b),
                    hop2_b: rel32_jmp(hop2_b, leaf_dst),
                    cyc_a: rel32_jmp(cyc_a, cyc_b),
                    cyc_b: rel32_jmp(cyc_b, cyc_a),
                    tail_mid: rel32_jmp(tail_mid, mid_pd_fn + 1),
                    mid_pd_fn: bytes.fromhex("90 c3"),
                },
                pdata_map={mid_pd_fn: (mid_pd_fn + 2, base + 0x3200)},
                unwind_map={base + 0x3200: (0, 0, [], None, 0, None, 0, None)},
            )
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img7, hop1_leaf), (True, "provably_nothrow_cfg_one_tail"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img7, hop1_throw), (False, "opaque_tail_target_opaque_nonleaf_call"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img7, hop2_a), (False, "opaque_tail_target_opaque_external_tailjmp"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img7, cyc_a), (False, "opaque_tail_target_opaque_external_tailjmp"))
            self.assertEqual(lift2il64._eh_verify_nothrow_cfg(img7, cyc_a, max_tail_hops=1, _visiting=frozenset({cyc_a})), (False, "opaque_tail_cycle"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img7, tail_mid), (False, "opaque_tail_target_opaque_mid_pdata_entry"))

            # 8. conditional early-ret + 1-hop tail-to-leaf vs tail-to-throw
            cond_leaf = base + 0x1700
            cond_throw = base + 0x1740
            img8 = make_img({
                leaf_dst: bytes.fromhex("89 c8 c3"),
                throw_dst: bytes.fromhex("ff d0 c3"),
                cond_leaf: bytes.fromhex("48 85 c9 74 01 c3") + rel32_jmp(cond_leaf + 6, leaf_dst),
                cond_throw: bytes.fromhex("48 85 c9 74 01 c3") + rel32_jmp(cond_throw + 6, throw_dst),
            })
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img8, cond_leaf), (True, "provably_nothrow_cfg_one_tail"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img8, cond_throw), (False, "opaque_tail_target_opaque_nonleaf_call"))

            # 9. overlapping insn, budget overflow (>128 insns), incomplete decode (invalid opcode 0x06)
            fn_ovl = base + 0x1800
            fn_big = base + 0x1900
            fn_badop = base + 0x1b00
            # fn_ovl: test ecx, ecx (85 c9); jz +3 -> jumps into byte 1 of `b8 c3 90 90 90` (mov eax, imm32)
            # 0x1800: 85 c9 (2B); 0x1802: 74 01 (2B -> target 0x1805); 0x1804: b8 c3 90 90 90 (5B); 0x1809: c3
            img9 = make_img(
                {
                    fn_ovl: bytes.fromhex("85 c9 74 01 b8 c3 90 90 90 c3"),
                    fn_big: (b"\x90" * 135) + b"\xc3",
                    fn_badop: bytes.fromhex("06 c3"),  # 0x06 invalid in 64-bit mode
                },
                pdata_map={fn_big: (fn_big + 136, base + 0x3300)},
                unwind_map={base + 0x3300: (0, 0, [], None, 0, None, 0, None)},
            )
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img9, fn_ovl), (False, "opaque_overlapping_insn"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img9, fn_big), (False, "opaque_cfg_budget_exceeded"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img9, fn_badop), (False, "opaque_incomplete_disasm"))

            # 10. tail exit budget: 4 distinct tail exits accepted, 5 distinct tail exits rejected
            def build_n_tail_exits(entry_va, targets):
                out = bytearray()
                cur = entry_va
                for i, tgt in enumerate(targets[:-1]):
                    # cmp ecx, i (83 f9 i, 3B); jnz +5 (75 05, 2B); jmp tgt (5B)
                    out += bytes([0x83, 0xf9, i, 0x75, 0x05])
                    out += rel32_jmp(cur + 5, tgt)
                    cur += 10
                out += rel32_jmp(cur, targets[-1])
                return bytes(out)

            t_list = [base + 0x2100 + 0x10 * i for i in range(5)]
            fn_4tails = base + 0x1c00
            fn_5tails = base + 0x1d00
            code_map_t = {t: bytes.fromhex("89 c8 c3") for t in t_list}
            code_map_t[fn_4tails] = build_n_tail_exits(fn_4tails, t_list[:4])
            code_map_t[fn_5tails] = build_n_tail_exits(fn_5tails, t_list[:5])
            img10 = make_img(code_map_t)
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img10, fn_4tails), (True, "provably_nothrow_cfg_one_tail"))
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img10, fn_5tails), (False, "opaque_tail_exit_budget_exceeded"))

            # 11. __slots__ read-only image works safely for both _eh_pdata_index and _eh_callee_is_nothrow_leaf
            fn_slot = base + 0x1e00
            img_slot = make_img({fn_slot: bytes.fromhex("89 c8 c3")}, slotted=True)
            self.assertEqual(lift2il64._eh_callee_is_nothrow_leaf(img_slot, fn_slot), (True, "provably_nothrow_leaf"))
            self.assertFalse(hasattr(img_slot, "_eh_leaf_cache"))
            self.assertFalse(hasattr(img_slot, "_eh_pdata_idx"))

            # 12. Non-.pdata 0xCC jump-gap tightening: forward jmp over non-0xCC then 0xCC padding
            #     counts as an external tail hop, so 2-hop chain is rejected while 1-hop leaf passes.
            fn_2hop_a = base + 0x1f00
            fn_2hop_b = base + 0x1f10
            fn_2hop_c = base + 0x1f20
            fn_1hop_a = base + 0x1f40
            fn_1hop_b = base + 0x1f50
            fn_intra_nocc = base + 0x1f70
            img12 = make_img({
                fn_2hop_a: rel32_jmp(fn_2hop_a, fn_2hop_b) + b"\x90\xcc\xcc",
                fn_2hop_b: rel32_jmp(fn_2hop_b, fn_2hop_c) + b"\x90\xcc\xcc",
                fn_2hop_c: bytes.fromhex("89 c8 c3"),
                fn_1hop_a: rel32_jmp(fn_1hop_a, fn_1hop_b) + b"\x90\xcc\xcc",
                fn_1hop_b: bytes.fromhex("89 c8 c3"),
                fn_intra_nocc: bytes.fromhex("eb 02 90 90 89 c8 c3"),
            })
            self.assertEqual(
                lift2il64._eh_callee_is_nothrow_leaf(img12, fn_2hop_a),
                (False, "opaque_tail_target_opaque_external_tailjmp"),
            )
            self.assertEqual(
                lift2il64._eh_callee_is_nothrow_leaf(img12, fn_1hop_a),
                (True, "provably_nothrow_cfg_one_tail"),
            )
            self.assertEqual(
                lift2il64._eh_callee_is_nothrow_leaf(img12, fn_intra_nocc),
                (True, "provably_nothrow_leaf"),
            )

    def test_lift2il64_eh_dtor_validation_and_specs(self):
        import struct
        import types
        import ehinfo64
        import lift2il64

        base = 0x180000000
        sec_rva = 0x1000
        sec_size = 0x2000
        va = base + 0x1040

        class _FakeInsn:
            def __init__(self, address):
                self.address = address

        def make_exec_img(code_map):
            buf = bytearray(b"\xcc" * sec_size)
            for cva, raw in code_map.items():
                off = (cva - base) - sec_rva
                buf[off:off + len(raw)] = raw
            sec = types.SimpleNamespace(
                VirtualAddress=sec_rva,
                Misc_VirtualSize=sec_size,
                SizeOfRawData=sec_size,
                Characteristics=0x60000020,
            )
            pe = types.SimpleNamespace(sections=[sec])

            class _ExecImg:
                def __init__(self):
                    self.base = base
                    self.pe = pe
                    self._buf = bytes(buf)
                    self._pdata = {}
                def read(self, addr, n):
                    rel = (addr - self.base) - sec_rva
                    if rel < 0 or rel + n > len(self._buf):
                        raise ValueError("oob")
                    return self._buf[rel:rel + n]
            return _ExecImg()

        src_two = "\n".join([
            "void FUN_180001000(__int64, int);",
            "void FUN_180001010(__int64, int, int);",
            "void FUN_180001020(__int64);",
            "void FUN_180001030(__int64);",
            "int FUN_1800011c0(int, int);",
            "",
            "int FUN_180001040(int a0, int a1)",
            "{",
            "    struct { __int64 q[2]; } lframe;",
            "    __int64 v1010;",
            "    unsigned int v1046;",
            "    __int64 v1058;",
            "    unsigned int v1079;",
            "    __int64 v1090;",
            "    __int64 v1104;",
            "    v1010 = (__int64)((__int64)&lframe);",
            "    FUN_180001000((__int64)(v1010), (int)(a0));",
            "    v1046 = (int)FUN_1800011c0((int)(a0), (int)10);",
            "    if ((int)(v1046) > (int)0) {",
            "        v1058 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001010((__int64)(v1058), (int)(a1), (int)(v1046));",
            "        v1079 = (int)FUN_1800011c0((int)(a1), (int)(v1046));",
            "        v1090 = (__int64)((__int64)&lframe + (__int64)8);",
            "        FUN_180001030((__int64)(v1090));",
            "    }",
            "    v1104 = (__int64)((__int64)&lframe);",
            "    FUN_180001020((__int64)(v1104));",
            "    return (int)((int)(v1046));",
            "}",
            "",
        ])
        calls = [
            (0x180001000, va + 0x20),  # ctor0
            (0x1800011c0, va + 0x38),  # work1
            (0x180001010, va + 0x50),  # ctor1
            (0x1800011c0, va + 0x64),  # work2
            (0x180001030, va + 0x78),  # dtor1 (setup at +0x72, after at +0x7d)
            (0x180001020, va + 0x90),  # dtor0
        ]
        ins_offs = [0x00, 0x20, 0x38, 0x50, 0x64, 0x72, 0x78, 0x7d, 0x90, 0x98]
        base_info = {
            "va": va, "fh": 4, "magic": 0x28, "max_state": 2, "unwind_help": 0,
            "frame": {"pushes": ["rdi"], "alloc": 0x50, "total": 0x58, "fpreg": None},
            "states": [
                {"state": 0, "to": -1, "action": 0x180001020,
                 "cleanup": {"calls": [{"target": 0x180001020, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
                {"state": 1, "to": 0, "action": 0x180001030,
                 "cleanup": {"calls": [{"target": 0x180001030, "via": "fh4-dtor", "rcx": ("frame", 40)}], "raw": []}},
            ],
            "tries": [],
        }

        def make_lf(ip2state, img):
            img._eh_info_cache = {va: dict(base_info, ip2state=ip2state)}
            img._is_eh_cache = {va: True}
            lf = object.__new__(lift2il64.Lifter)
            lf.img = img
            lf.va = va
            lf.size = 0xb0
            lf.ins = [_FakeInsn(va + o) for o in ins_offs]
            lf.eh_call_vas = list(calls)
            lf.frame_region = (-56, -40)
            lf.gs_cookie_fo = None
            lf.eh_help = None
            lf.saves = {}
            lf.spilled = set()
            lf.opts = {}
            return lf

        dtor0_va = 0x180001020
        dtor1_va = 0x180001030
        rel_leaf_va = base + 0x1500
        dtor1_tail = b"\xe9" + struct.pack("<i", rel_leaf_va - (dtor1_va + 5)) + b"\xcc"

        with mock.patch.object(ehinfo64, "pdata", side_effect=lambda im: getattr(im, "_pdata", {})):
            # (a) Throwing dtor1: as_built & earlier_setup accepted; lost_parent (explicit & non-explicit) & stale_inner rejected
            img_throw = make_exec_img({
                dtor0_va: bytes.fromhex("c3"),
                dtor1_va: bytes.fromhex("ff d0 c3"),  # throwing (call rax)
            })
            lf_as_built = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x78, 0)], img_throw)
            out_ab, ok_ab = lift2il64.rebuild_eh_raii_scopes(src_two, lf_as_built)
            self.assertTrue(ok_ab)
            self.assertEqual(lf_as_built.eh_raii_reason, "applied")
            self.assertEqual(lf_as_built.eh_raii_detail, "")
            self.assertIn("#if defined(_MSC_VER) && _MSC_VER >= 1900\n#define C2_DTOR_MAY_THROW noexcept(false)\n#else\n#define C2_DTOR_MAY_THROW\n#endif", out_ab)
            self.assertIn("~EhObj0_FUN_180001020();", out_ab)
            self.assertIn("~EhObj1_FUN_180001030() C2_DTOR_MAY_THROW;", out_ab)
            self.assertEqual(len(lf_as_built.eh_raii_dtor_specs), 2)
            sp0, sp1 = lf_as_built.eh_raii_dtor_specs
            self.assertEqual(sp0["source_noexcept_spec"], "unknown_from_binary")
            self.assertEqual(sp1["source_noexcept_spec"], "unknown_from_binary")
            self.assertEqual(sp1["parent_state"], 0)
            self.assertEqual(sp1["dtor_va"], dtor1_va)
            self.assertEqual(sp1["receiver_loc"], ("frame", -48))
            self.assertTrue(sp1["binary_ip2state_agreed"])
            self.assertFalse(sp1["callee_nothrow_proved"])
            self.assertTrue(sp1["emit_may_throw"])
            self.assertEqual(sp1["callee_proof"], "opaque_nonleaf_call")
            self.assertNotEqual(sp1["callee_proof"], "ip2state_exact")
            self.assertFalse(sp0["binary_ip2state_agreed"])
            self.assertTrue(sp0["callee_nothrow_proved"])
            self.assertFalse(sp0["emit_may_throw"])
            self.assertEqual(sp0["callee_proof"], "provably_nothrow_leaf")

            lf_earlier = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x72, 0)], img_throw)
            _, ok_es = lift2il64.rebuild_eh_raii_scopes(src_two, lf_earlier)
            self.assertTrue(ok_es)
            self.assertEqual(lf_earlier.eh_raii_reason, "applied")
            self.assertEqual(lf_earlier.eh_raii_detail, "")
            self.assertTrue(lf_earlier.eh_raii_dtor_specs[1]["binary_ip2state_agreed"])

            # lost_parent explicit: (dtor1_va, -1) -> Step 6 rejection
            lf_lp_exp = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x78, -1)], img_throw)
            _, ok_lpe = lift2il64.rebuild_eh_raii_scopes(src_two, lf_lp_exp)
            self.assertFalse(ok_lpe)
            self.assertEqual(lf_lp_exp.eh_raii_reason, "ip2state_explicit_entry_mismatch")

            # lost_parent non-explicit: (setup_va, -1) -> Step 8 opaque dtor rejection
            lf_lp_non = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x72, -1)], img_throw)
            _, ok_lpn = lift2il64.rebuild_eh_raii_scopes(src_two, lf_lp_non)
            self.assertFalse(ok_lpn)
            self.assertEqual(lf_lp_non.eh_raii_reason, "ip2state_dtor_opaque_mismatch")
            self.assertEqual(lf_lp_non.eh_raii_detail, "opaque_nonleaf_call")

            # stale_inner: (after_dtor1_va, 0) -> Step 8 opaque dtor rejection
            lf_stale = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x7d, 0)], img_throw)
            _, ok_st = lift2il64.rebuild_eh_raii_scopes(src_two, lf_stale)
            self.assertFalse(ok_st)
            self.assertEqual(lf_stale.eh_raii_reason, "ip2state_dtor_opaque_mismatch")
            self.assertEqual(lf_stale.eh_raii_detail, "opaque_nonleaf_call")

            # (b) Compressed ip2state (no dtor transitions): throwing rejected, leaf & 1-hop tail-leaf accepted
            compressed = [(va + 0x38, 0), (va + 0x64, 1)]
            lf_c_throw = make_lf(compressed, img_throw)
            _, ok_ct = lift2il64.rebuild_eh_raii_scopes(src_two, lf_c_throw)
            self.assertFalse(ok_ct)
            self.assertEqual(lf_c_throw.eh_raii_reason, "ip2state_dtor_opaque_mismatch")
            self.assertEqual(lf_c_throw.eh_raii_detail, "opaque_nonleaf_call")

            img_leaf = make_exec_img({dtor0_va: bytes.fromhex("c3"), dtor1_va: bytes.fromhex("89 c8 c3")})
            lf_c_leaf = make_lf(compressed, img_leaf)
            _, ok_cl = lift2il64.rebuild_eh_raii_scopes(src_two, lf_c_leaf)
            self.assertTrue(ok_cl)
            self.assertEqual(lf_c_leaf.eh_raii_detail, "")
            self.assertEqual(lf_c_leaf.eh_raii_dtor_specs[1]["callee_proof"], "provably_nothrow_leaf")
            self.assertEqual(lf_c_leaf.eh_raii_dtor_specs[1]["source_noexcept_spec"], "unknown_from_binary")

            img_tail = make_exec_img({
                dtor0_va: bytes.fromhex("c3"),
                dtor1_va: dtor1_tail,
                rel_leaf_va: bytes.fromhex("89 c8 c3"),
            })
            lf_c_tail = make_lf(compressed, img_tail)
            _, ok_ctl = lift2il64.rebuild_eh_raii_scopes(src_two, lf_c_tail)
            self.assertTrue(ok_ctl)
            self.assertEqual(lf_c_tail.eh_raii_detail, "")
            self.assertEqual(lf_c_tail.eh_raii_dtor_specs[1]["callee_proof"], "provably_nothrow_cfg_one_tail")

            # (c) Step 2b normal-path destructor invariant checks (target, receiver, successor chain)
            def run_step2b(dtor_callee=dtor0_va, dtor_loc=("frame", -56), st_to=-1, anc_set=None):
                st_info = [{"state": 0, "to": st_to, "dtor_va": dtor0_va, "loc_key": ("frame", -56)}]
                ancs = [set() if anc_set is None else set(anc_set)]
                ctor_c = {"line": 0, "callee": 0x180001000, "arg_locs": [(("frame", -56), ())], "block": 0}
                work_c = {"line": 1, "callee": 0x1800011c0, "arg_locs": [(None, ())], "block": 0}
                dtor_c = {"line": 2, "callee": dtor_callee, "arg_locs": [(dtor_loc, ())], "block": 0}
                matched = {0: {"ctor": ctor_c, "dtors": [dtor_c], "scope_end": 2, "ctor_block": 0, "sub_dtor_by_blk": {}}}
                blocks = {0: {"id": 0, "parent": None, "start": 0, "end": 3, "kind": "root"}}
                block_of = [0, 0, 0]
                lf_d = object.__new__(lift2il64.Lifter)
                lf_d.img = img_leaf
                lf_d.va = va
                lf_d.size = 0x60
                lf_d.ins = [_FakeInsn(va + o) for o in (0x00, 0x10, 0x20, 0x30)]
                lf_d.eh_call_vas = [(0x180001000, va + 0x10), (0x1800011c0, va + 0x20), (dtor_callee, va + 0x30)]
                info_d = {"ip2state": [(va + 0x20, 0), (va + 0x30, -1)]}
                return lift2il64._eh_validate_ip2state(
                    lf_d, info_d, st_info, ancs, matched, [ctor_c, work_c, dtor_c], blocks, block_of
                )

            self.assertEqual(run_step2b(), (True, "ok"))
            self.assertEqual(run_step2b(dtor_callee=0x180001099), (False, "dtor_target_mismatch"))
            self.assertEqual(run_step2b(dtor_loc=("frame", -48)), (False, "dtor_receiver_mismatch"))
            self.assertEqual(run_step2b(st_to=0, anc_set=set()), (False, "dtor_successor_chain_mismatch"))

            # (d) R6 policy P2 + Syntax A tests:
            # 1. Throwing-outer destructor (dtor0 unproved, actual == expected == -1; dtor1 proven leaf)
            img_throw_outer = make_exec_img({
                dtor0_va: bytes.fromhex("ff d0 c3"),  # unproved throwing outer dtor
                dtor1_va: bytes.fromhex("89 c8 c3"),  # proven leaf inner dtor
            })
            lf_to = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x90, -1)], img_throw_outer)
            out_to, ok_to = lift2il64.rebuild_eh_raii_scopes(src_two, lf_to)
            self.assertTrue(ok_to)
            self.assertEqual(lf_to.eh_raii_reason, "applied")
            sp0_to, sp1_to = lf_to.eh_raii_dtor_specs
            self.assertTrue(sp0_to["binary_ip2state_agreed"])
            self.assertFalse(sp0_to["callee_nothrow_proved"])
            self.assertTrue(sp0_to["emit_may_throw"])
            self.assertEqual(sp0_to["callee_proof"], "opaque_nonleaf_call")
            self.assertNotEqual(sp0_to["callee_proof"], "ip2state_exact")
            self.assertEqual(sp0_to["normal_calls"][0]["callee_proof"], "opaque_nonleaf_call")
            self.assertTrue(sp1_to["callee_nothrow_proved"])
            self.assertFalse(sp1_to["emit_may_throw"])
            self.assertIn("#if defined(_MSC_VER) && _MSC_VER >= 1900\n#define C2_DTOR_MAY_THROW noexcept(false)\n#else\n#define C2_DTOR_MAY_THROW\n#endif\nstruct EhObj0_FUN_180001020", out_to)
            self.assertIn("~EhObj0_FUN_180001020() C2_DTOR_MAY_THROW;", out_to)
            self.assertIn("~EhObj1_FUN_180001030();", out_to)

            # 2. All-leaf destructors: zero-diff (NO C2_DTOR_MAY_THROW macro or qualifier emitted)
            lf_all_leaf = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x78, 0), (va + 0x90, -1)], img_tail)
            out_al, ok_al = lift2il64.rebuild_eh_raii_scopes(src_two, lf_all_leaf)
            self.assertTrue(ok_al)
            for sp in lf_all_leaf.eh_raii_dtor_specs:
                self.assertTrue(sp["callee_nothrow_proved"])
                self.assertFalse(sp["emit_may_throw"])
                self.assertNotEqual(sp["callee_proof"], "ip2state_exact")
            self.assertNotIn("C2_DTOR_MAY_THROW", out_al)
            self.assertIn("~EhObj0_FUN_180001020();", out_al)
            self.assertIn("~EhObj1_FUN_180001030();", out_al)

            # 3. 3-object throwing-inner destructor (Outer & Inner proven leaves, Middle unproved):
            #    ONLY ~EhObj1 gets C2_DTOR_MAY_THROW (refutes root-only shortcuts).
            dtor2_va = 0x180001038
            img_three = make_exec_img({
                dtor0_va: bytes.fromhex("c3"),        # Outer leaf
                dtor1_va: bytes.fromhex("ff d0 c3"),  # Middle throwing (state 1 -> 0)
                dtor2_va: bytes.fromhex("89 c8 c3"),  # Inner leaf (state 2 -> 1)
            })
            src_three = "\n".join([
                "void FUN_180001000(__int64, int);",
                "void FUN_180001010(__int64, int);",
                "void FUN_180001018(__int64, int);",
                "void FUN_180001020(__int64);",
                "void FUN_180001030(__int64);",
                "void FUN_180001038(__int64);",
                "int FUN_1800011c0(int, int);",
                "",
                "int FUN_180001040(int a0, int a1)",
                "{",
                "    struct { __int64 q[3]; } lframe;",
                "    __int64 v1001;",
                "    int v1002;",
                "    __int64 v1003;",
                "    int v1004;",
                "    __int64 v1005;",
                "    int v1006;",
                "    __int64 v1007;",
                "    __int64 v1008;",
                "    __int64 v1009;",
                "    v1001 = (__int64)((__int64)&lframe);",
                "    FUN_180001000((__int64)(v1001), (int)(a0));",
                "    v1002 = (int)FUN_1800011c0((int)(a0), (int)1);",
                "    v1003 = (__int64)((__int64)&lframe + (__int64)8);",
                "    FUN_180001010((__int64)(v1003), (int)(v1002));",
                "    v1004 = (int)FUN_1800011c0((int)(a1), (int)2);",
                "    v1005 = (__int64)((__int64)&lframe + (__int64)16);",
                "    FUN_180001018((__int64)(v1005), (int)(v1004));",
                "    v1006 = (int)FUN_1800011c0((int)(v1002), (int)(v1004));",
                "    v1007 = (__int64)((__int64)&lframe + (__int64)16);",
                "    FUN_180001038((__int64)(v1007));",
                "    v1008 = (__int64)((__int64)&lframe + (__int64)8);",
                "    FUN_180001030((__int64)(v1008));",
                "    v1009 = (__int64)((__int64)&lframe);",
                "    FUN_180001020((__int64)(v1009));",
                "    return (int)(v1006);",
                "}",
                "",
            ])
            calls_three = [
                (0x180001000, va + 0x10),  # ctor0
                (0x1800011c0, va + 0x20),  # work0
                (0x180001010, va + 0x30),  # ctor1
                (0x1800011c0, va + 0x40),  # work1
                (0x180001018, va + 0x50),  # ctor2
                (0x1800011c0, va + 0x60),  # work2
                (dtor2_va, va + 0x70),     # dtor2 (Inner)
                (dtor1_va, va + 0x80),     # dtor1 (Middle)
                (dtor0_va, va + 0x90),     # dtor0 (Outer)
            ]
            ins_three = [0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0x98]
            info_three = {
                "va": va, "fh": 4, "magic": 0x28, "max_state": 3, "unwind_help": 0,
                "frame": {"pushes": ["rdi"], "alloc": 0x50, "total": 0x58, "fpreg": None},
                "states": [
                    {"state": 0, "to": -1, "action": dtor0_va,
                     "cleanup": {"calls": [{"target": dtor0_va, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
                    {"state": 1, "to": 0, "action": dtor1_va,
                     "cleanup": {"calls": [{"target": dtor1_va, "via": "fh4-dtor", "rcx": ("frame", 40)}], "raw": []}},
                    {"state": 2, "to": 1, "action": dtor2_va,
                     "cleanup": {"calls": [{"target": dtor2_va, "via": "fh4-dtor", "rcx": ("frame", 48)}], "raw": []}},
                ],
                "tries": [],
                "ip2state": [(va + 0x20, 0), (va + 0x40, 1), (va + 0x60, 2), (va + 0x70, 1), (va + 0x80, 0)],
            }
            img_three._eh_info_cache = {va: info_three}
            img_three._is_eh_cache = {va: True}
            lf_three = object.__new__(lift2il64.Lifter)
            lf_three.img = img_three
            lf_three.va = va
            lf_three.size = 0xb0
            lf_three.ins = [_FakeInsn(va + o) for o in ins_three]
            lf_three.eh_call_vas = list(calls_three)
            lf_three.frame_region = (-56, -32)
            lf_three.gs_cookie_fo = None
            lf_three.eh_help = None
            lf_three.saves = {}
            lf_three.spilled = set()
            lf_three.opts = {}
            out_3, ok_3 = lift2il64.rebuild_eh_raii_scopes(src_three, lf_three)
            self.assertTrue(ok_3)
            self.assertEqual([sp["emit_may_throw"] for sp in lf_three.eh_raii_dtor_specs], [False, True, False])
            self.assertEqual([sp["callee_nothrow_proved"] for sp in lf_three.eh_raii_dtor_specs], [True, False, True])
            self.assertIn("~EhObj0_FUN_180001020();", out_3)
            self.assertIn("~EhObj1_FUN_180001030() C2_DTOR_MAY_THROW;", out_3)
            self.assertIn("~EhObj2_FUN_180001038();", out_3)

            # 4. Two-return-path outer destructor (sub_dtor_by_blk + unproved outer dtor)
            src_two_ret = "\n".join([
                "void FUN_180001000(__int64, int);",
                "void FUN_180001020(__int64);",
                "int FUN_1800011c0(int, int);",
                "",
                "int FUN_180001040(int a0, int a1)",
                "{",
                "    struct { __int64 q[1]; } lframe;",
                "    __int64 v1001;",
                "    int v1002;",
                "    __int64 v1003;",
                "    __int64 v1004;",
                "    v1001 = (__int64)((__int64)&lframe);",
                "    FUN_180001000((__int64)(v1001), (int)(a0));",
                "    v1002 = (int)FUN_1800011c0((int)(a0), (int)(a1));",
                "    if ((int)(v1002) > (int)0) {",
                "        v1003 = (__int64)((__int64)&lframe);",
                "        FUN_180001020((__int64)(v1003));",
                "        return (int)(v1002);",
                "    }",
                "    v1004 = (__int64)((__int64)&lframe);",
                "    FUN_180001020((__int64)(v1004));",
                "    return (int)(a1);",
                "}",
                "",
            ])
            calls_2ret = [
                (0x180001000, va + 0x10),  # ctor0
                (0x1800011c0, va + 0x20),  # work0
                (dtor0_va, va + 0x38),     # early-return dtor0 (sub_dtor_by_blk)
                (dtor0_va, va + 0x50),     # fallthrough dtor0
            ]
            ins_2ret = [0x00, 0x10, 0x20, 0x38, 0x50, 0x58]
            info_2ret = {
                "va": va, "fh": 4, "magic": 0x28, "max_state": 1, "unwind_help": 0,
                "frame": {"pushes": ["rdi"], "alloc": 0x50, "total": 0x58, "fpreg": None},
                "states": [
                    {"state": 0, "to": -1, "action": dtor0_va,
                     "cleanup": {"calls": [{"target": dtor0_va, "via": "fh4-dtor", "rcx": ("frame", 32)}], "raw": []}},
                ],
                "tries": [],
                "ip2state": [(va + 0x20, 0), (va + 0x38, -1)],
            }
            img_2ret = make_exec_img({dtor0_va: bytes.fromhex("ff d0 c3")})
            img_2ret._eh_info_cache = {va: info_2ret}
            img_2ret._is_eh_cache = {va: True}
            lf_2ret = object.__new__(lift2il64.Lifter)
            lf_2ret.img = img_2ret
            lf_2ret.va = va
            lf_2ret.size = 0x70
            lf_2ret.ins = [_FakeInsn(va + o) for o in ins_2ret]
            lf_2ret.eh_call_vas = list(calls_2ret)
            lf_2ret.frame_region = (-56, -48)
            lf_2ret.gs_cookie_fo = None
            lf_2ret.eh_help = None
            lf_2ret.saves = {}
            lf_2ret.spilled = set()
            lf_2ret.opts = {}
            out_2ret, ok_2ret = lift2il64.rebuild_eh_raii_scopes(src_two_ret, lf_2ret)
            self.assertTrue(ok_2ret)
            self.assertEqual(len(lf_2ret.eh_raii_dtor_specs), 1)
            sp_2ret = lf_2ret.eh_raii_dtor_specs[0]
            self.assertEqual(len(sp_2ret["normal_calls"]), 2)
            self.assertTrue(sp_2ret["binary_ip2state_agreed"])
            self.assertFalse(sp_2ret["callee_nothrow_proved"])
            self.assertTrue(sp_2ret["emit_may_throw"])
            self.assertEqual(sp_2ret["callee_proof"], "opaque_nonleaf_call")
            self.assertIn("#define C2_DTOR_MAY_THROW noexcept(false)", out_2ret)
            self.assertIn("~EhObj0_FUN_180001020() C2_DTOR_MAY_THROW;", out_2ret)

            # 5. Macro name collision guard fails closed
            src_collide = "// C2_DTOR_MAY_THROW\n" + src_two
            lf_col = make_lf([(va + 0x38, 0), (va + 0x64, 1), (va + 0x90, -1)], img_throw_outer)
            out_col, ok_col = lift2il64.rebuild_eh_raii_scopes(src_collide, lf_col)
            self.assertEqual((out_col, ok_col), (src_collide, False))
            self.assertEqual(lf_col.eh_raii_reason, "dtor_macro_name_collision")

    def test_lift2il64_vex256_lane_ops_and_bitscan_guards(self):
        import lift2il64 as L
        for mn in ("vinsertf128", "vextractf128", "vinserti128", "vextracti128", "vperm2f128", "vperm2i128"):
            self.assertIn(mn, L.VEX_LANE_256)
        self.assertEqual(L.Lifter.cc_of("je", "zonly"), "e")
        self.assertEqual(L.Lifter.cc_of("jne", "zonly"), "ne")
        for undef_j in ("jl", "jg", "jb", "ja", "jle", "jge"):
            self.assertIsNone(L.Lifter.cc_of(undef_j, "zonly"))

        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            return

        class _TinyImg:
            def __init__(self, raw):
                self._raw = raw
                self.base = 0x180000000
                self.md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
                self.md.detail = True
            def insns(self, va, size):
                return list(self.md.disasm(self._raw[:size], va))
            def read(self, va, n):
                return b"\x00" * n

        # vmovups ymm0,[rdx]; vinsertf128 ymm0,ymm0,[r8],1; vperm2f128 ymm0,ymm0,ymm0,0x31; vextractf128 [rcx],ymm0,1; vzeroupper; ret
        code_lane_f = bytes.fromhex("c5fc1002 c4c37d180001 c4e37d06c031 c4e37d190101 c5f877 c3")
        src_lf, _ = L.unit(_TinyImg(code_lane_f), 0x180001000, len(code_lane_f))
        self.assertIn("_mm256_insertf128_ps", src_lf)
        self.assertIn("_mm256_permute2f128_ps", src_lf)
        self.assertIn("_mm256_extractf128_ps", src_lf)
        self.assertIn("void FUN_180001000(", src_lf)

        # vmovdqu ymm0,[rdx]; vinserti128 ymm0,ymm0,[r8],1; vperm2i128 ymm0,ymm0,ymm0,0x21; vextracti128 [rcx],ymm0,1; vzeroupper; ret
        code_lane_i = bytes.fromhex("c5fe6f02 c4c37d380001 c4e37d46c021 c4e37d390101 c5f877 c3")
        src_li, _ = L.unit(_TinyImg(code_lane_i), 0x180001000, len(code_lane_i))
        self.assertIn("_mm256_inserti128_si256", src_li)
        self.assertIn("_mm256_permute2x128_si256", src_li)
        self.assertIn("_mm256_extracti128_si256", src_li)

        # tzcnt eax, ecx; ret
        src_tz, _ = L.unit(_TinyImg(bytes.fromhex("f30fbcc1 c3")), 0x180001000, 5)
        self.assertIn("#include <immintrin.h>", src_tz)
        self.assertIn("_tzcnt_u32", src_tz)

        # lzcnt rax, rcx; ret
        src_lz, _ = L.unit(_TinyImg(bytes.fromhex("f3480fbdc1 c3")), 0x180001000, 6)
        self.assertIn("#include <intrin.h>", src_lz)
        self.assertIn("__lzcnt64", src_lz)

        # bsf eax, ecx; cmovne edx, eax; mov eax, edx; ret
        src_bsf, _ = L.unit(_TinyImg(bytes.fromhex("0fbcc1 0f45d0 8bc2 c3")), 0x180001000, 9)
        self.assertIn("_BitScanForward", src_bsf)
        self.assertIn("_c2_bsf32", src_bsf)

        # bsf eax, ecx; jl +2; ret; mov eax, 1; ret -> undefined flag after bsf must fail closed
        code_bad_bsf = bytes.fromhex("0fbcc1 7c01 c3 b801000000 c3")
        with self.assertRaises(L.Unsupported):
            L.unit(_TinyImg(code_bad_bsf), 0x180001000, len(code_bad_bsf))

    def test_lift2il64_pdata_span_contiguous_chaininfo_and_noncontig_guard(self):
        import struct
        import lift2il64 as L

        # Build fake image with 4 .pdata entries:
        #   primary A [0x1000, 0x1020) unwind=0x2000 (flags=0)
        #   chained A2 [0x1020, 0x1040) unwind=0x2010 (flags=4 -> chains to A)
        #   chained X [0x1040, 0x1060) unwind=0x2030 (flags=4 -> chains to unrelated root 0x2050!)
        #   primary B [0x2000, 0x2030) unwind=0x2050 (flags=0)
        mem = bytearray(0x4000)
        # unwind A at 0x2000: flags=0, ncode=0
        mem[0x2000:0x2004] = bytes([0x01, 0x04, 0x00, 0x00])
        # unwind A2 at 0x2010: flags=4 (0x21), ncode=0, chained RT -> A
        mem[0x2010:0x2014] = bytes([0x21, 0x00, 0x00, 0x00])
        struct.pack_into("<III", mem, 0x2014, 0x1000, 0x1020, 0x2000)
        # unwind X at 0x2030: flags=4 (0x21), ncode=0, chained RT -> B (unrelated!)
        mem[0x2030:0x2034] = bytes([0x21, 0x00, 0x00, 0x00])
        struct.pack_into("<III", mem, 0x2034, 0x2000, 0x2030, 0x2050)
        # unwind B at 0x2050: flags=0, ncode=0
        mem[0x2050:0x2054] = bytes([0x01, 0x04, 0x00, 0x00])
        # .pdata table at 0x3000
        struct.pack_into("<III", mem, 0x3000, 0x1000, 0x1020, 0x2000)
        struct.pack_into("<III", mem, 0x300C, 0x1020, 0x1040, 0x2010)
        struct.pack_into("<III", mem, 0x3018, 0x1040, 0x1060, 0x2030)
        struct.pack_into("<III", mem, 0x3024, 0x2000, 0x2030, 0x2050)

        class _DD:
            VirtualAddress = 0x3000
            Size = 48
        class _Opt:
            DATA_DIRECTORY = [None, None, None, _DD()]
        class _Pe:
            OPTIONAL_HEADER = _Opt()
            def get_data(self, rva, n):
                return bytes(mem[rva:rva + n])
        class _Img:
            base = 0x180000000
            pe = _Pe()

        sp = L.pdata_span(_Img())
        self.assertEqual(sp[0x180001000], {"size": 0x40, "fragments": 2})
        self.assertEqual(sp[0x180002000], {"size": 0x30, "fragments": 1})
        self.assertNotIn(0x180001020, sp)
        self.assertEqual(L.pdata_span(_Img(), 0x180001000), (0x40, 2))

    def test_eh_callee_this_extent_and_eh_helpers_ijmp_guards(self):
        import ehlocal64
        import ehobj64
        import lift2il64 as L

        # ehlocal64 / ehobj64 must decline ijmp / icall targets cleanly (IAT slots are not code functions)
        fake_ijmp_info = {
            "va": 0x180001000, "fh": 4, "tries": [],
            "states": [{"state": 0, "to": -1, "action": 0x180005000,
                        "cleanup": {"calls": [{"target": 0x180005000, "via": "ijmp", "rcx": ("frame", 32)}], "raw": []}}],
        }
        fake_ijmp_home = {
            "va": 0x180001000, "fh": 4, "tries": [],
            "states": [{"state": 0, "to": -1, "action": 0x180005000,
                        "cleanup": {"calls": [{"target": 0x180005000, "via": "icall", "rcx": ("home", 0, 0)}], "raw": []}}],
        }
        with mock.patch("ehinfo64.eh_info", return_value=fake_ijmp_info):
            self.assertIsNone(ehlocal64.frame_local(object(), 0x180001000))
        with mock.patch("ehinfo64.eh_info", return_value=fake_ijmp_home):
            self.assertIsNone(ehobj64.ctor_text(object(), 0x180001000, 16))

        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            return

        # mov rbx, rcx; mov [rbx], edx; mov [rbx+4], r8d; ret -> extent 8
        code = bytes.fromhex("488bd9 8913 44894304 c3")
        md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
        md.detail = True
        class _ExtImg:
            base = 0x180000000
            def __init__(self):
                self.md = md
                self._eh_pdata_idx = ({}, [], [])
            def is_code(self, va):
                return 0x180001000 <= va < 0x180001000 + len(code)
            def insns(self, va, sz):
                off = va - 0x180001000
                return list(self.md.disasm(code[off:off + sz], va))
        self.assertEqual(L._eh_callee_this_extent(_ExtImg(), 0x180001000), 8)

    def test_calleesum_ltcgstub_avx_and_ncolil_ltcg_ipra(self):
        import calleesum
        import ltcgstub
        import ncolil

        self.assertEqual(calleesum.FULL64["ymm3"], "xmm3")
        self.assertEqual(calleesum.FULL64["zmm7"], "xmm7")
        self.assertEqual(ltcgstub.full("ymm5", x64=True), "xmm5")
        self.assertEqual(ltcgstub.full("zmm2", x64=True), "xmm2")

        # Verify ltcg=True tightens non-exported external-linkage callees while keeping exported & ltcg=False ABI fallback
        def _fake_pair(fn, sym_ptr, ext_call_sym, is_ext_link):
            w9 = 0x2020 if is_ext_link else 0x20
            if fn == "caller":
                pre = [
                    "I 1000 call | t1:1004 <- s0:1004",
                    "R 0 0 0 0 0 0",
                    "R 1 0 0 0 1 1004",
                    "R 2 0 0 0 4 1004",
                    f"S {ext_call_sym:x} 0 0 0 0 0 0 0 0 {w9:x} 0",
                    "I 1010 ret | <-",
                ]
                return (fn, pre, list(pre), sym_ptr)
            post = [
                "I 2000 mov | rax=r:1004 <- rcx=x:1004",
                "R 0 0 0 0 0 0",
                "R 1 0 0 0 1 1004",
                "R 2 0 0 0 1 1004",
                "I 2010 ret | <-",
            ]
            return (fn, list(post), post, sym_ptr)

        pairs_ext = [
            _fake_pair("ext_helper", 0xAAAA, 0, True),
            _fake_pair("caller", 0xBBBB, 0xAAAA, True),
        ]
        # Default non-LTCG: external linkage must NOT be tightened
        self.assertEqual(ncolil.infer_callee_clobbers(pairs_ext, "19.16.27054-x64", ltcg=False), {})
        # LTCG non-exported: tightened to {"rax"}
        rs_ltcg = ncolil.infer_callee_clobbers(pairs_ext, "19.16.27054-x64", ltcg=True, exported_syms={"caller"})
        self.assertIn("caller", rs_ltcg)
        self.assertEqual(rs_ltcg["caller"]["1000"], {"rax"})
        # LTCG exported callee negative control: must stay full Win64 ABI (not tightened)
        self.assertEqual(
            ncolil.infer_callee_clobbers(pairs_ext, "19.16.27054-x64", ltcg=True, exported_syms={"ext_helper"}),
            {},
        )

    def test_pdb_lproc_ncol_entries_1916_1929(self):
        core = (
            "NColProcessCandidate",
            "NColProcessCandidateRegion",
            "NColBestCoverage",
            "NColDeterminePhysregAvail",
            "NColRewriteCandidate",
            "NColSpillAllocatedReg",
            "NColSubsumption",
        )
        for ver, exp_funcs, exp_absent, extra in (
            ("19.16.27054-x64", 350, 69, ("@tailmatch@12",)),
            ("19.29.30159-x64", 352, 66, ("@tailmatch@12", "@GetInlinee@28", "@InlineInlinee@28")),
        ):
            t = json.loads((ROOT / "tools" / "c2builds" / f"{ver}.json").read_text(encoding="utf-8"))
            self.assertEqual(len(t["functions"]), exp_funcs)
            self.assertEqual(len(t["absent_functions"]), exp_absent)
            for fn in core:
                self.assertIn("@" + fn + "@4", t["functions"])
                self.assertNotIn(fn, t["absent_functions"])
                self.assertEqual(t["functions"]["@" + fn + "@4"][2], "pdb")
            for k in extra:
                self.assertIn(k, t["functions"])

    def test_lift2il64_r8_vex_sse41_f16c_bmi_shrd_and_guards(self):
        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            self.skipTest("capstone unavailable")
        import lift2il64 as L

        md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
        md.detail = True

        class _TinyImg:
            base = 0x180000000
            dir64 = set()

            def __init__(self, code):
                self._c = code
                self.md = md

            def is_code(self, va):
                return 0x180001000 <= va < 0x180001000 + len(self._c)

            def is_ro(self, va, n):
                return False

            def read(self, va, n):
                off = va - 0x180001000
                return self._c[off:off + n]

            def insns(self, va, sz):
                return list(self.md.disasm(self.read(va, sz), va))

            def tls_start(self):
                return None

        # vpermps ymm0, ymm1, ymm2; ret -> arg order must be (vals=a2/ymm2, idx=a1/ymm1)
        src_perm, _ = L.unit(_TinyImg(bytes.fromhex("c4e27516c2 c3")), 0x180001000, 6)
        self.assertIn("_mm256_permutevar8x32_ps", src_perm)
        self.assertIn("#include <immintrin.h>", src_perm)

        # vcvtph2ps ymm0, xmm0; ret
        src_f16, _ = L.unit(_TinyImg(bytes.fromhex("c4e27d13c0 c3")), 0x180001000, 6)
        self.assertIn("_mm256_cvtph_ps", src_f16)

        # vptest xmm0, xmm1; je +6; mov eax, 2; ret; mov eax, 1; ret
        # il2c inverts the early-return branch: if (testz != 1) return 2; return 1;
        code_pt = bytes.fromhex("c4e27917c1 7406 b802000000 c3 b801000000 c3")
        src_pt, _ = L.unit(_TinyImg(code_pt), 0x180001000, len(code_pt))
        self.assertIn("_mm_testz_si128", src_pt)
        self.assertIn("!= (int)1", src_pt)

        # vptest xmm0, xmm1; jl +5; mov eax, 1; ret -> must reject undefined flag after vptest
        code_pt_bad = bytes.fromhex("c4e27917c1 7c05 b801000000 c3")
        with self.assertRaises(L.Unsupported):
            L.unit(_TinyImg(code_pt_bad), 0x180001000, len(code_pt_bad))

        # bsf eax, ecx; cmovne edx, eax; mov eax, edx; ret -> eax not live-in, must use _nz
        src_bsf, _ = L.unit(_TinyImg(bytes.fromhex("0fbcc1 0f45d0 8bc2 c3")), 0x180001000, 9)
        self.assertIn("_c2_bsf32_nz", src_bsf)
        self.assertNotIn("v1001", src_bsf)

        # andn eax, ecx, edx; ret
        src_andn, _ = L.unit(_TinyImg(bytes.fromhex("c4e270f2c2 c3")), 0x180001000, 6)
        self.assertIn("~", src_andn)
        self.assertIn("&", src_andn)

        # rorx rax, rcx, 17; ret
        src_rorx, _ = L.unit(_TinyImg(bytes.fromhex("c4e3fbf0c111 c3")), 0x180001000, 7)
        self.assertIn("_rotr64", src_rorx)
        self.assertIn("#include <intrin.h>", src_rorx)

        # shrd eax, edx, 24; ret
        src_shrd, _ = L.unit(_TinyImg(bytes.fromhex("0facd018 c3")), 0x180001000, 5)
        self.assertIn(">> (unsigned char)24", src_shrd)
        self.assertIn("<< (unsigned char)8", src_shrd)

    def test_lift2il64_r10a_flags_movaps_double_and_scalar_upper_lanes(self):
        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            self.skipTest("capstone unavailable")
        import lift2il64 as L

        md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
        md.detail = True

        class _TinyImg:
            base = 0x180000000
            dir64 = set()

            def __init__(self, code):
                self._c = code
                self.md = md

            def is_code(self, va):
                return 0x180001000 <= va < 0x180001000 + len(self._c)

            def is_ro(self, va, n):
                return False

            def read(self, va, n):
                off = va - 0x180001000
                return self._c[off:off + n]

            def insns(self, va, sz):
                return list(self.md.disasm(self.read(va, sz), va))

            def tls_start(self):
                return None

        # Unknown flags after shrd must be refused in jcc, setcc, and cmov (never 0 == 0)
        for hx in (
            "0facd018 7406 b801000000 c3 b802000000 c3",  # shrd; je
            "0facd018 0f94c0 c3",                         # shrd; sete al
            "0facd018 0f44c2 c3",                         # shrd; cmove eax, edx
        ):
            code = bytes.fromhex(hx)
            with self.assertRaises(L.Unsupported):
                L.unit(_TinyImg(code), 0x180001000, len(code))

        # blsr sets ZF/SF (CF is not from dst): je/jne and jns/js allowed, jb refused
        code_blsr_je = bytes.fromhex("c4e278f3c9 7506 b801000000 c3 b802000000 c3")
        src_blsr, _ = L.unit(_TinyImg(code_blsr_je), 0x180001000, len(code_blsr_je))
        self.assertNotIn("(int)0 == (int)0", src_blsr)
        code_blsr_jb = bytes.fromhex("c4e278f3c9 7206 b801000000 c3 b802000000 c3")
        with self.assertRaises(L.Unsupported):
            L.unit(_TinyImg(code_blsr_jb), 0x180001000, len(code_blsr_jb))

        # blsmsk + jns uses signed comparison on the computed result
        code_blsmsk = bytes.fromhex("c4e278f3d1 7906 b801000000 c3 b802000000 c3")
        src_blsmsk, _ = L.unit(_TinyImg(code_blsmsk), 0x180001000, len(code_blsmsk))
        self.assertNotIn("(int)0 < (int)0", src_blsmsk)

        # bextr defines ZF only: je allowed, js refused
        code_bextr_je = bytes.fromhex("c4e268f7c1 7406 b801000000 c3 b802000000 c3")
        src_bextr, _ = L.unit(_TinyImg(code_bextr_je), 0x180001000, len(code_bextr_je))
        self.assertIn("_bextr_u32", src_bextr)
        self.assertNotIn("(int)0 == (int)0", src_bextr)
        code_bextr_js = bytes.fromhex("c4e268f7c1 7806 b801000000 c3 b802000000 c3")
        with self.assertRaises(L.Unsupported):
            L.unit(_TinyImg(code_bextr_js), 0x180001000, len(code_bextr_js))

        # movaps xmm1, xmm0 carrying a double must not truncate through (float)
        code_dcopy = bytes.fromhex("f20f1001 0f28c8 f20f58c8 660f28c1 c3")
        src_dcopy, _ = L.unit(_TinyImg(code_dcopy), 0x180001000, len(code_dcopy))
        self.assertNotIn("(float)", src_dcopy)

        # sqrtss/rsqrtss/rcpss into a distinct register must preserve dst's upper lanes (no v_u_xmm0)
        for op_hx, intr in (
            ("0f1009 0f28c1 f30f51c1 0f1102 c3", "_mm_sqrt_ss"),
            ("0f1009 0f28c1 f30f52c1 0f1102 c3", "_mm_rsqrt_ss"),
            ("0f1009 0f28c1 f30f53c1 0f1102 c3", "_mm_rcp_ss"),
        ):
            code_ss = bytes.fromhex(op_hx)
            src_ss, _ = L.unit(_TinyImg(code_ss), 0x180001000, len(code_ss))
            self.assertIn(intr, src_ss)
            self.assertIn("_mm_move_ss", src_ss)
            self.assertNotIn("v_u_xmm", src_ss)

    def test_r10b_x64check_tls_dir_names_and_lift2il64_ga_tls(self):
        import struct
        import tempfile
        import x64check as xc

        # Build minimal synthetic PE32+ bytes with NO .tls section and a TLS directory in .rdata
        base = 0x140000000
        tls_start = base + 0x2100
        tls_end = tls_start + 0x40
        tls_idx_va = base + 0x2080
        guard_va = tls_start + 0x14
        init_va = base + 0x1080
        fn_va = base + 0x1000
        # Code: 5-byte call rel32 to init_va, 4-byte placeholder imm (SECREL guard_va), ret
        disp_init = (init_va - (fn_va + 5)) & 0xFFFFFFFF
        text = bytearray(0x200)
        text[0:10] = b"\xe8" + struct.pack("<I", disp_init) + struct.pack("<I", 0x14) + b"\xc3"
        rdata = bytearray(0x200)
        # TLS directory at rdata+0x00 (RVA 0x2000)
        struct.pack_into("<QQQQII", rdata, 0x00, tls_start, tls_end, tls_idx_va, 0, 0, 0)
        struct.pack_into("<Q", rdata, 0x80, 0)
        buf = bytearray(0x600)
        struct.pack_into("<2s", buf, 0, b"MZ")
        struct.pack_into("<I", buf, 0x3C, 0x80)
        pe_off = 0x80
        buf[pe_off:pe_off + 4] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        opt = pe_off + 24
        struct.pack_into("<H", buf, opt, 0x20B)
        struct.pack_into("<Q", buf, opt + 24, base)
        # DATA_DIRECTORY[9] (TLS)
        struct.pack_into("<II", buf, opt + 112 + 8 * 9, 0x2000, 0x28)
        sec_off = opt + 0xF0
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".text\0\0\0", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40, b".rdata\0\0", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
        buf[0x200:0x400] = text
        buf[0x400:0x600] = rdata

        with tempfile.TemporaryDirectory() as td:
            pe_path = Path(td) / "syn.exe"
            pe_path.write_bytes(bytes(buf))
            pe = xc.Pe(str(pe_path))
            self.assertEqual(pe.secrel(guard_va), 0x14)
            with self.assertRaises(ValueError):
                pe.secrel(tls_end + 0x10)

            names_json = Path(td) / "names.json"
            names_json.write_text(json.dumps({
                "__tls_guard": hex(guard_va),
                "__dyn_tls_on_demand_init": hex(init_va),
            }), encoding="utf-8")
            nmap = xc.load_names(str(names_json))
            self.assertEqual(nmap["__tls_guard"], guard_va)
            self.assertEqual(nmap["__dyn_tls_on_demand_init"], init_va)

            names_txt = Path(td) / "names.txt"
            names_txt.write_text(f"# comment\n__tls_guard {hex(guard_va)}\n__dyn_tls_on_demand_init {hex(init_va)}\n", encoding="utf-8")
            self.assertEqual(xc.load_names(str(names_txt)), nmap)

            class _FakeCoff:
                sections = [None, {"data": b"\xe8\x00\x00\x00\x00\x00\x00\x00\x00\xc3", "relocs": [(1, 1, 0x04), (5, 2, 0x0B)]}]
                symbols = {
                    0: {"name": "FUN_140001000", "value": 0, "section": 1, "type": 0x20, "storage": 2},
                    1: {"name": "__dyn_tls_on_demand_init", "value": 0, "section": 0, "type": 0, "storage": 2},
                    2: {"name": "__tls_guard", "value": 0, "section": 0, "type": 0, "storage": 2},
                }

                def functions(self):
                    return [self.symbols[0]]

            fc = _FakeCoff()
            # Positive match with names map
            self.assertEqual(xc.compare(fc, pe, fc.symbols[0], fn_va, 10, names=nmap), [])
            # Negative: missing names map fails cleanly
            errs_missing = xc.compare(fc, pe, fc.symbols[0], fn_va, 10, names={})
            self.assertTrue(any("__dyn_tls_on_demand_init" in e for e in errs_missing))
            self.assertTrue(any("__tls_guard" in e for e in errs_missing))
            # Negative: wrong VA fails cleanly
            bad_map = dict(nmap, __tls_guard=guard_va + 4)
            errs_bad = xc.compare(fc, pe, fc.symbols[0], fn_va, 10, names=bad_map)
            self.assertTrue(any("__tls_guard" in e for e in errs_bad))

        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            self.skipTest("capstone unavailable")
        import lift2il64 as L

        md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
        md.detail = True

        class _TlsImg:
            base = 0x140000000
            dir64 = set()

            def __init__(self, code):
                self._c = code
                self.md = md

            def is_code(self, va):
                return 0x140001000 <= va < 0x140002000

            def is_ro(self, va, n):
                return False

            def read(self, va, n):
                off = va - 0x140001000
                return self._c[off:off + n] if 0 <= off < len(self._c) else b""

            def insns(self, va, sz):
                return list(self.md.disasm(self.read(va, sz), va))

            def tls_start(self):
                return 0x140005000

        # /GA mov form: mov rax, gs:[0x58]; mov rcx, [rax]; mov eax, [rcx+0x10]; ret
        c_mov = bytes.fromhex("65488b042558000000 488b08 8b4110 c3")
        src_mov, _ = L.unit(_TlsImg(c_mov), 0x140001000, len(c_mov))
        self.assertIn("extern __declspec(thread) unsigned char g_140005010[];", src_mov)

        # /GA add form: mov rax, gs:[0x58]; mov ecx, 0x10; add rcx, [rax]; mov eax, [rcx]; ret
        c_add = bytes.fromhex("65488b042558000000 b910000000 480308 8b01 c3")
        src_add, _ = L.unit(_TlsImg(c_add), 0x140001000, len(c_add))
        self.assertIn("extern __declspec(thread) unsigned char g_140005010[];", src_add)

        # /GA add r_const, r_tls_base form: mov rax, gs:[0x58]; mov rbx, [rax]; mov ecx, 0x10; add rcx, rbx; mov eax, [rcx]; ret
        c_add2 = bytes.fromhex("65488b042558000000 488b18 b910000000 4801d9 8b01 c3")
        src_add2, _ = L.unit(_TlsImg(c_add2), 0x140001000, len(c_add2))
        self.assertIn("extern __declspec(thread) unsigned char g_140005010[];", src_add2)

        # /GA guard+init stripped cleanly when guard byte is not read afterwards (offset in callee-saved r12)
        c_grd = bytes.fromhex(
            "65488b042558000000 488b18 41bc20000000 420fb60c23 84c9 750a e820000000 420fb60c23 8b4310 c3"
        )
        src_grd, lf_grd = L.unit(_TlsImg(c_grd), 0x140001000, len(c_grd))
        self.assertTrue(bool(lf_grd.tls_guard_insns))
        self.assertNotIn("FUN_140001041", src_grd)
        self.assertIn("extern __declspec(thread) unsigned char g_140005010[];", src_grd)

        # Negative guard test: when the loaded TLS byte IS returned (live user), its load must NOT be dropped
        c_grd_live = bytes.fromhex(
            "65488b042558000000 488b18 41bc20000000 420fb60c23 84c9 7505 e820000000 89c8 c3"
        )
        src_live, _ = L.unit(_TlsImg(c_grd_live), 0x140001000, len(c_grd_live))
        self.assertIn("g_140005020", src_live)

    def test_r10c_c2slots_1929_table_rules(self):
        import c2slots
        # 1. lod_bits next=0 node layout ([next, base, lo, hi]) vs 17.00 next=12 ([base, lo, hi, next])
        bits_1929, tr_1929 = c2slots.lod_bits([[0, 64, 0b101, 0b10]], {"bits": 64, "next": 0, "words": 4})
        self.assertEqual(bits_1929, {64, 66, 97})
        self.assertFalse(tr_1929)
        bits_1700, tr_1700 = c2slots.lod_bits([[64, 0b101, 0b10, 0]], {"bits": 64, "next": 12, "words": 4})
        self.assertEqual(bits_1700, {64, 66, 97})
        self.assertFalse(tr_1700)

        # 2. size_over_80 skips the 2x limit only when BOTH element and colour are > 0x80
        elems = {
            0: {"idx": 0, "size": 64, "uses": 10, "param": False, "never": False, "align": 4, "gs": 0, "lod": [2, 3]},
            1: {"idx": 1, "size": 200, "uses": 5, "param": False, "never": False, "align": 4, "gs": 0, "lod": [2, 3]},
            2: {"idx": 2, "size": 200, "uses": 10, "param": False, "never": False, "align": 4, "gs": 0, "lod": [0, 1]},
            3: {"idx": 3, "size": 500, "uses": 5, "param": False, "never": False, "align": 4, "gs": 0, "lod": [0, 1]},
        }
        base_fn = {"npc": 0, "ebp": False, "nparams": 0, "gs": 0, "gscopies": 0, "alloc": 0, "cap": 16,
                   "tround": 16, "undo": False, "up": True, "palign": True}
        m_new = c2slots.Model(elems, {i: elems[i]["lod"] for i in elems}, dict(base_fn, size_over_80=True), 4).run([0, 1, 2, 3])
        m_old = c2slots.Model(elems, {i: elems[i]["lod"] for i in elems}, dict(base_fn, size_over_80=False), 4).run([0, 1, 2, 3])
        self.assertEqual(len(m_new["cols"]), 3)  # (200+500) share; (64+200) does not
        self.assertEqual(len(m_old["cols"]), 4)  # old rule also splits 500 from 200

        # 3. stdsort vs qsort produces exact MSVC std::sort ordering for > 32 colours
        big_elems = {
            i: {"idx": i, "size": 16, "uses": (i % 7) + 1, "param": False, "never": False,
                "align": 4, "gs": 0, "lod": [j for j in range(40) if j != i]}
            for i in range(40)
        }
        r_std = c2slots.Model(big_elems, {i: big_elems[i]["lod"] for i in big_elems},
                              dict(base_fn, sort="stdsort"), 40).run(list(range(40)))
        r_qs = c2slots.Model(big_elems, {i: big_elems[i]["lod"] for i in big_elems},
                             dict(base_fn, sort="qsort"), 40).run(list(range(40)))
        # Both must be non-increasing by 1000*uses//size, while tie order differs between std::sort and qsort
        keys_std = [1000 * c["uses"] // c["size"] for c in r_std["cols"]]
        self.assertEqual(keys_std, sorted(keys_std, reverse=True))
        self.assertNotEqual([c["created"] for c in r_std["cols"]], [c["created"] for c in r_qs["cols"]])

        # 4. build_info exposes 19.29 regsym_stride and alloca_bits
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
            info = c2slots.build_info()
            self.assertEqual(info["regsym_stride"], 0x60)
            self.assertEqual(info["alloca_bits"], [0x40000, 0x20000])
            self.assertEqual(info["sbv"]["next"], 0)
            self.assertTrue(info["rules"]["size_over_80"])
            self.assertEqual(info["rules"]["sort"], "stdsort")

    def test_r10d_c2ncol_1929_byname_flags_and_why_markers(self):
        import c2ncol
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
            # Unmapped bit in REGSET & bitvector is dropped cleanly (not passed through raw)
            trace = "\n".join([
                'E 0 0 6 0 0 0 0 0 0 0 0 | "?f@@YAHH@Z" 2000',
                'E 1 0 9 0 0 0 0 0 0 0 0 | 100 11 [0 2 228 1 2000 1] [0 0 0 0 0 0]',
                'E 2 0 10 0 0 0 0 0 0 0 0 | 2000 1000 0 0',
            ])
            fns = c2ncol.parse_all(trace, fn_flags=True)
            self.assertEqual(fns[0]["fflags"], 0x2080)
            self.assertEqual(fns[0]["perfunc"]["e4"], 0x2080)
            self.assertEqual(fns[0]["perfunc"]["e8"], 0x0)
            self.assertEqual(fns[0]["regsets"][0]["regs"], [1, 320])

        # --why report marks GIVEBACK candidate (by reg family) as not in reg, and rbp frame pointer via useable/avail
        cands_fp = [
            {"name": "x$1", "prio": 100, "first": 1, "last": 10, "choices": ["ebx"],
             "regions": [{"reg": "ebx", "first": 1, "last": 10, "benefit": "a"}], "final": None,
             "useable": [[0, 0x1ff9e, 0, 0]]},
        ]
        rep_fp = c2ncol.report(cands_fp, ["rbx"], state={"maxlive": 3, "ntup": 4, "live": [1]*4, "blk": [0]*4})
        self.assertIn("given back by NColPostspill (not in ebx)", rep_fp)
        self.assertIn("rbp: frame pointer", rep_fp)
        cands_ok = [
            {"name": "x$1", "prio": 100, "first": 1, "last": 10, "choices": ["ebp"],
             "regions": [{"reg": "ebp", "first": 1, "last": 10, "benefit": "a"}], "final": None,
             "useable": [[0, 0x1ffde, 0, 0]]},
        ]
        rep_ok = c2ncol.report(cands_ok, [], state={"maxlive": 3, "ntup": 4, "live": [1]*4, "blk": [0]*4})
        self.assertNotIn("given back by NColPostspill", rep_ok)
        self.assertNotIn("rbp: frame pointer", rep_ok)
        # Made-up standalone --why test sources live under tests/data/ncol_why/
        self.assertTrue((ROOT / "tests" / "data" / "ncol_why" / "giveback.cpp").is_file())
        self.assertTrue((ROOT / "tests" / "data" / "ncol_why" / "rbp_fp.cpp").is_file())

    def test_r11_c2ltcg_slots_link_inputs_nongl_and_snap(self):
        import c2ltcg
        self.assertIn("slots", c2ltcg.SUBS)
        self.assertEqual(c2ltcg.MODS["slots"], "c2slots")
        self.assertTrue(c2ltcg._is_link_input("stub.obj"))
        self.assertTrue(c2ltcg._is_link_input("EXT.LIB"))
        self.assertFalse(c2ltcg._is_link_input("a.cpp"))

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            main_c = td / "main.cpp"
            main_c.write_text("int f() { return 0; }\n", encoding="utf-8")
            stub_c = td / "stub.cpp"
            stub_c.write_text("int g() { return 1; }\n", encoding="utf-8")
            pre_obj = td / "pre.obj"
            pre_obj.write_bytes(b"PRE_OBJ")
            pre_lib = td / "pre.lib"
            pre_lib.write_bytes(b"PRE_LIB")
            extra_obj = td / "extra.obj"
            extra_obj.write_bytes(b"EXTRA_OBJ")
            calls = []

            def fake_plain(args, trace=True, extra_env=None):
                calls.append(list(args))
                for a in args:
                    if a.startswith("/Fo"):
                        Path(a[3:]).write_bytes(b"COMPILED")
                return 0, ""

            rc, out, dll = c2ltcg.build(
                [str(main_c), str(pre_obj)], ["/nologo", "/c", "/O2", "/GL", "-GL"], str(td), [], fake_plain,
                trace=False, extra_objs=[str(extra_obj), str(pre_lib)], nongl_srcs=[str(stub_c)],
            )
            # dll is None because fake link does not emit ltcg.dll, so build() returns rc or 1 (1)
            self.assertIsNone(dll)
            self.assertEqual(rc, 1)
            self.assertEqual(out, "")
            # main.cpp compiled with /GL; stub.cpp compiled WITHOUT /GL or -GL; prebuilt .obj/.lib never compiled
            self.assertEqual(len(calls), 3)
            self.assertIn("/GL", calls[0])
            self.assertEqual(calls[0][-1], str(main_c))
            self.assertNotIn("/GL", calls[1])
            self.assertNotIn("-GL", calls[1])
            self.assertEqual(calls[1][-1], str(stub_c))
            self.assertEqual(calls[2][:2], ["--tool", "link"])
            for p in (pre_obj, extra_obj, pre_lib):
                self.assertIn(str(p), calls[2])
                self.assertTrue(p.is_file())
            # Missing pre-built object/library fails cleanly without invoking cl or link
            calls.clear()
            rc_miss, out_miss, dll_miss = c2ltcg.build(
                [str(main_c)], ["/nologo", "/c", "/O2"], str(td), [], fake_plain,
                trace=False, extra_objs=[str(td / "missing.obj")],
            )
            self.assertEqual(rc_miss, 1)
            self.assertIsNone(dll_miss)
            self.assertIn("missing object/library", out_miss)

            # --snap forwards --export to c2slots without colliding with DLL --export
            captured = {}
            fake_slots = mock.MagicMock()
            fake_slots.build_info.return_value = {}
            fake_slots.main.side_effect = lambda argv: (captured.setdefault("argv", argv) and 0) or 0
            snap_path = td / "snap.json"
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                with mock.patch("importlib.import_module", return_value=fake_slots):
                    rc_snap = c2ltcg.main([
                        "slots", str(main_c), "--export", "dll_sym", "--snap", str(snap_path),
                        "--func", "f", "--", "/O2",
                    ])
            self.assertEqual(rc_snap, 0)
            self.assertIn("--export", captured["argv"])
            self.assertIn(os.path.abspath(str(snap_path)), captured["argv"])
            self.assertNotIn("dll_sym", captured["argv"])

            # --snap=... and --obj=... equals-form parsing, plus missing-value refusal
            captured.clear()
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                with mock.patch("importlib.import_module", return_value=fake_slots):
                    rc_eq = c2ltcg.main([
                        "slots", str(main_c), "--obj=" + str(extra_obj), "--snap=" + str(snap_path),
                        "--func", "f", "--", "/O2",
                    ])
            self.assertEqual(rc_eq, 0)
            self.assertIn("--export", captured["argv"])
            self.assertIn(os.path.abspath(str(snap_path)), captured["argv"])
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                with self.assertRaises(SystemExit) as cm_val:
                    c2ltcg.main(["slots", str(main_c), "--obj"])
            self.assertIn("requires a value", str(cm_val.exception))

            # --snap rejected on unsupported subcommand (e.g. asm)
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                with self.assertRaises(SystemExit) as cm:
                    c2ltcg.main(["asm", str(main_c), "--snap", str(snap_path)])
            self.assertIn("--snap is supported only", str(cm.exception))

            # 19.16 c2ltcg slots refuses cleanly before any compile/link call
            p16 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools" / "c2ltcg.py"), "--c2", "19.16", "slots",
                 str(main_c), "--func", "f", "--", "/O2"],
                capture_output=True, text=True,
                env={**os.environ, "C2TRACE_REMOTE": "0", "MSVC_REMOTE": "0", "C2SCOPE_NO_UPDATE_CHECK": "1"},
            )
            self.assertNotEqual(p16.returncode, 0)
            self.assertNotIn("Traceback", p16.stderr)
            self.assertIn("not ported", (p16.stdout + p16.stderr).lower())

    def test_r13_c2ltcg_sched(self):
        import c2ltcg
        for sub, mod in (("sched", "c2sched_x64"), ("schedwant", "schedwant")):
            self.assertIn(sub, c2ltcg.SUBS)
            self.assertEqual(c2ltcg.MODS[sub], mod)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "main.cpp"
            src.write_text("int f() { return 0; }\n", encoding="utf-8")
            snap = str(Path(td) / "snap.json")
            got = []
            fake = mock.MagicMock()
            fake.main.side_effect = lambda argv: got.append(argv) or 0
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                with mock.patch("importlib.import_module", return_value=fake):
                    self.assertEqual(c2ltcg.main(["sched", str(src), "--export", "dll_sym", "--snap", snap, "--il",
                                                  "--", "/O2"]), 0)
                    with self.assertRaises(SystemExit) as cm:
                        c2ltcg.main(["sched", "diff", str(src)])
                    self.assertIn("c2sched_x64.py diff", str(cm.exception))
                    with self.assertRaises(SystemExit) as cm:
                        c2ltcg.main(["schedwant", str(src), "--func", "f", "--snap", snap])
                    self.assertIn("--snap is supported only", str(cm.exception))
            self.assertEqual(got, [[str(src), "--il", "--export", os.path.abspath(snap), "--", "/O2"]])

            # link.exe leaves an empty image for an unknown --export: its message, not a parse error
            def empty_link(args, trace=True, extra_env=None):
                out = next(a[a.index(":") + 1:] if a.startswith("/OUT:") else a[3:]
                           for a in args if a.startswith(("/OUT:", "/Fo")))
                Path(out).write_bytes(b"" if args[0] == "--tool" else b"OBJ")
                return (96, "LNK1120") if args[0] == "--tool" else (0, "")
            self.assertEqual(c2ltcg.build([str(src)], ["/O2"], td, ["nosuch"], empty_link, trace=False),
                             (96, "LNK1120", None))

    def test_r13_sched_slot_answers(self):
        """Probe 10 (19.29): the variables whose stack slot an address-taken variable shares, per region."""
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
            code = (
                "import sys; sys.path.insert(0, %r); import c2sched_x64 as S\n"
                "h = S.hooks(False, il=True); assert len(h) == S.SLOT + 1, len(h)\n"
                "assert h[-1].startswith('1034bb39=ecx'), h[-1]\n"
                "log = '|'.join(['# thread 1', 'E 0 0 0 0 ~ \"f\" 1 1 0', 'E 1 0 4 0 ~ 10 20', 'E 2 0 10 0 ~ a0', 'X 3 0 10 0 ~ 1',"
                " 'E 4 0 10 0 ~ b0', 'X 5 0 10 0 ~ 0', 'E 6 0 1 0 ~ 1']).replace('|', chr(10)).replace('~', '|')\n"
                "r = S.parse(log)[0]['regions']; assert [x.get('slot') for x in r] == [[0xa0]], r\n"
            ) % str(ROOT / "tools")
            p = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env=dict(os.environ))
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            code38 = (
                "import sys; sys.path.insert(0, %r); import c2sched_x64 as S\n"
                "h = S.hooks(False, il=True); assert len(h) == S.SLOT, len(h)\n"
                "log = '|'.join(['# thread 1', 'E 0 0 0 0 ~ \"f\" 1 1 0 0', 'E 1 0 4 0 ~ 10 20',"
                " 'E 2 0 10 0 ~ a0', 'X 3 0 10 0 ~ 1', 'E 4 0 1 0 ~ 1']).replace('|', chr(10)).replace('~', '|')\n"
                "r = S.parse(log)[0]['regions']; assert [x.get('slot') for x in r] == [None], r\n"
            ) % str(ROOT / "tools")
            p38 = subprocess.run([sys.executable, "-B", "-c", code38], capture_output=True, text=True, env=dict(os.environ))
        self.assertEqual((p38.returncode, p38.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
