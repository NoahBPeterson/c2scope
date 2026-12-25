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
            ("roundtrip.py", [dummy_src], "lift2il64.py"),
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
                self.assertIn("c2trace.py", h_reg)
                self.assertNotIn("c2ncol.py", h_reg)
                h_ord = neartriage.next_step({"class": "operand-order", "sub": "compare"}, ctx)
                self.assertIn("c2trace.py", h_ord)
                self.assertNotIn("symkeys.py", h_ord)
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


if __name__ == "__main__":
    unittest.main()
