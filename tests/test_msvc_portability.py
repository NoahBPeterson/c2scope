import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import msvc


class MsvcPortabilityTests(unittest.TestCase):
    def test_tool_path_dirs_finds_companion_dll_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "Common7" / "IDE").mkdir(parents=True)
            (root / "COMMON" / "MSDEV98" / "BIN").mkdir(parents=True)
            with mock.patch.object(msvc, "TC", root):
                dirs = msvc.tool_path_dirs()
            self.assertEqual(
                dirs,
                [
                    msvc.winpath(root / "VC" / "Bin"),
                    msvc.winpath(root / "Common7" / "IDE"),
                    msvc.winpath(root / "COMMON" / "MSDEV98" / "BIN"),
                ],
            )

    def test_tool_path_dirs_falls_back_to_vc_bin(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(msvc, "TC", root):
                dirs = msvc.tool_path_dirs()
            self.assertEqual(dirs, [msvc.winpath(root / "VC" / "Bin")])

    def test_env_uses_tool_path_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "Common7" / "IDE").mkdir(parents=True)
            with mock.patch.object(msvc, "TC", root), mock.patch.object(msvc, "NATIVE", False):
                expected = [msvc.winpath(root / "VC" / "Bin"), msvc.winpath(root / "Common7" / "IDE")]
                e = msvc.env()
                self.assertEqual(e["WINEPATH"], ";".join(expected))
            with mock.patch.object(msvc, "TC", root), mock.patch.object(msvc, "NATIVE", True):
                expected = [msvc.winpath(root / "VC" / "Bin"), msvc.winpath(root / "Common7" / "IDE")]
                e = msvc.env()
                self.assertTrue(e["PATH"].startswith(os.pathsep.join(expected) + os.pathsep))

    @unittest.skipIf(os.name == "nt", "no wineserver on Windows")
    def test_server_alive_finds_the_socket_of_each_wine_build(self):
        import socket
        with tempfile.TemporaryDirectory(dir="/tmp") as td:      # (a socket's path is limited to about 100 characters)
            prefix = Path(td) / "p"
            prefix.mkdir()
            st = prefix.stat()
            name = "server-%x-%x/socket" % (st.st_dev, st.st_ino)
            with mock.patch.object(msvc, "PREFIX", prefix), mock.patch.dict(os.environ, {"TMPDIR": td}):
                self.assertEqual(msvc.server_sockets(), ["/tmp/.wine-%d/%s" % (os.getuid(), name),
                                                         "/run/user/%d/wine/%s" % (os.getuid(), name)])
                self.assertFalse(msvc.server_alive())
                (prefix / "wineserver").write_text("wine-AbCdEf")
                path = Path(td) / "wine-AbCdEf" / name
                self.assertEqual(msvc.server_sockets()[2], str(path))
                path.parent.mkdir(parents=True)
                with socket.socket(socket.AF_UNIX) as s:
                    s.bind(str(path))
                    s.listen(1)
                    self.assertTrue(msvc.server_alive())
                self.assertFalse(msvc.server_alive())            # the file is there, nobody listens

    @unittest.skipIf(os.name == "nt", "no wineserver on Windows")
    def test_ensure_wine_starts_no_second_keeper(self):
        # (server_alive before the start, after it, keeper running) -> keepers started
        for before, after, keeper, want in ((False, True, 0, 1), (False, True, 7, 1), (False, False, 0, 1),
                                            (False, False, 7, 0), (True, True, 0, 1), (True, True, 7, 0)):
            with self.subTest(before=before, after=after, keeper=keeper), tempfile.TemporaryDirectory() as td, \
                    mock.patch.object(msvc, "PREFIX", Path(td)), mock.patch.object(msvc, "NATIVE", False), \
                    mock.patch.object(msvc, "KEEP", True), mock.patch.dict(os.environ, {"MSVC_ENSURE_WINE": "1"}), \
                    mock.patch.object(msvc, "server_alive", side_effect=[before, after]), \
                    mock.patch.object(msvc, "keeper_pid", return_value=keeper), \
                    mock.patch.object(msvc, "server_answers", return_value=True), \
                    mock.patch.object(msvc, "stop_keeper"), \
                    mock.patch.object(msvc.subprocess, "run"), mock.patch.object(msvc, "start_keeper") as start:
                msvc.ensure_wine({})
                self.assertEqual(start.call_count, want)
                os.unlink(td + ".lock")

    def test_run_no_uac_virt_fallback_executes_command(self):
        with tempfile.TemporaryFile() as out, mock.patch.object(msvc, "_get_win_token_apis", return_value=False):
            rc = msvc.run_no_uac_virt([sys.executable, "-c", "print('ok')"], stdout=out)
            out.seek(0)
            self.assertEqual(rc, 0)
            self.assertEqual(out.read().decode().strip(), "ok")

    def test_run_no_uac_virt_windows_api_sequence(self):
        calls = []

        class FakeHandle:
            def __init__(self, value=None):
                self.value = value

        class FakeDword:
            def __init__(self, value=0):
                self.value = value

        class FakeWintypes:
            HANDLE = FakeHandle
            DWORD = FakeDword

        class FakeProc:
            _handle = 123

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def wait(self, timeout=None):
                calls.append(("wait", timeout))
                return 0

            def kill(self):
                calls.append(("kill",))

        def fake_open(hproc, access, out_tok):
            calls.append(("open", hproc.value, access))
            out_tok["ref"].value = 456
            return True

        def fake_set(htok, cls, buf, size):
            calls.append(("set", htok.value, cls, buf["ref"].value, size))
            return True

        def fake_close(htok):
            calls.append(("close", htok.value))
            return True

        def fake_resume(hproc):
            calls.append(("resume", hproc.value))
            return 0

        class FakeCtypes:
            @staticmethod
            def byref(obj):
                return {"ref": obj}

            @staticmethod
            def sizeof(_obj):
                return 4

        apis = (FakeCtypes, FakeWintypes, fake_open, fake_set, fake_close, fake_resume)
        with mock.patch.object(msvc, "_get_win_token_apis", return_value=apis), \
             mock.patch.object(subprocess, "Popen", return_value=FakeProc()):
            rc = msvc.run_no_uac_virt(["cl.exe"], timeout=30)
        self.assertEqual(rc, 0)
        self.assertEqual(
            calls,
            [
                ("open", 123, msvc._WIN_TOKEN_ADJUST_DEFAULT),
                ("set", 456, msvc._WIN_TOKEN_VIRTUALIZATION_ENABLED, 0, 4),
                ("close", 456),
                ("resume", 123),
                ("wait", 30),
            ],
        )

    def test_run_no_uac_virt_resume_failure_kills_and_raises(self):
        killed = []

        class FakeHandle:
            def __init__(self, value=None):
                self.value = value

        class FakeDword:
            def __init__(self, value=0):
                self.value = value

        class FakeWintypes:
            HANDLE = FakeHandle
            DWORD = FakeDword

        class FakeProc:
            _handle = 123

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def wait(self, timeout=None):
                return 0

            def kill(self):
                killed.append(True)

        class FakeCtypes:
            @staticmethod
            def byref(obj):
                return {"ref": obj}

            @staticmethod
            def sizeof(_obj):
                return 4

        apis = (FakeCtypes, FakeWintypes, lambda *a: False, lambda *a: True, lambda *a: True, lambda *a: -1)
        with mock.patch.object(msvc, "_get_win_token_apis", return_value=apis), \
             mock.patch.object(subprocess, "Popen", return_value=FakeProc()):
            with self.assertRaises(OSError):
                msvc.run_no_uac_virt(["cl.exe"])
        self.assertTrue(killed)

    @unittest.skipIf(os.name == "nt", "fcntl is POSIX")
    def test_ensure_wine_recovers_a_prefix_whose_server_is_gone(self):
        calls = []
        with tempfile.TemporaryDirectory() as td:
            prefix = Path(td) / "wineprefix"
            prefix.mkdir()
            with mock.patch.object(msvc, "NATIVE", False), mock.patch.object(msvc, "PREFIX", prefix), \
                 mock.patch.object(msvc, "KEEP", True), \
                 mock.patch.object(msvc, "server_alive", return_value=False), \
                 mock.patch.object(msvc, "recover_wine", side_effect=lambda e: calls.append("recover")), \
                 mock.patch.object(msvc, "start_keeper", side_effect=lambda e: calls.append("keeper")), \
                 mock.patch.dict(os.environ, {"MSVC_ENSURE_WINE": "1"}):
                msvc.ensure_wine({})
        self.assertEqual(calls, ["recover", "keeper"])

    def test_run_retries_once_after_a_stale_server_port(self):
        resets, runs = [], []

        def fake_run(cmd, env_, out, timeout):
            runs.append(cmd)
            if len(runs) == 1:
                out.write(b"wine: cannot find the server port: 0x0000044e\n")
                return 1
            out.write(b"ok\n")
            return 0

        with mock.patch.object(msvc, "NATIVE", False), \
             mock.patch.object(msvc, "run_remote", return_value=None), \
             mock.patch.object(msvc, "env", return_value={}), \
             mock.patch.object(msvc, "ensure_wine", side_effect=lambda e, reset=False: resets.append(reset)), \
             mock.patch.object(msvc, "tc", return_value=Path("cl.exe")), \
             mock.patch.object(msvc, "convert", side_effect=lambda a: a), \
             mock.patch.object(msvc, "run_tree", side_effect=fake_run):
            rc, text = msvc.run("cl", ["/c", "x.c"], capture=True)
        self.assertEqual((rc, text), (0, "ok\n"))
        self.assertEqual(resets, [False, True])
        self.assertEqual(len(runs), 2)

    def _run_with(self, results, answers=True, tool="cl"):
        """msvc.run with run_tree giving `results` ((rc, output) per compile) in turn, and the health check
        `answers`. -> (msvc.run's answer, the compiles run, ensure_wine's reset arguments)."""
        resets, runs = [], []

        def fake_run(cmd, env_, out, timeout):
            rc, text = results[len(runs)]
            runs.append(cmd)
            out.write(text)
            return rc

        with mock.patch.object(msvc, "NATIVE", False), \
             mock.patch.object(msvc, "run_remote", return_value=None), \
             mock.patch.object(msvc, "env", return_value={}), \
             mock.patch.object(msvc, "ensure_wine", side_effect=lambda e, reset=False: resets.append(reset)), \
             mock.patch.object(msvc, "server_answers", return_value=answers) as health, \
             mock.patch.object(msvc, "tc", return_value=Path("cl.exe")), \
             mock.patch.object(msvc, "convert", side_effect=lambda a: a), \
             mock.patch.object(msvc, "run_tree", side_effect=fake_run):
            r = msvc.run(tool, ["/c", "x.c"], capture=True)
        self.health = health.call_count
        return r, len(runs), resets

    def test_run_retries_a_silent_failure_without_a_reset_when_the_server_answers(self):
        self.assertEqual(self._run_with([(2, b""), (0, b"x.c\n")]), ((0, "x.c\n"), 2, [False]))

    def test_run_resets_the_server_only_when_it_does_not_answer(self):
        self.assertEqual(self._run_with([(2, b"\r\n"), (0, b"x.c\n")], answers=False), ((0, "x.c\n"), 2, [False, True]))

    def test_run_retries_a_silent_failure_once_only(self):
        self.assertEqual(self._run_with([(2, b""), (2, b"")]), ((2, ""), 2, [False]))

    def test_run_shows_the_error_the_retry_prints(self):
        err = b"x.c(1) : error C2059: syntax error\n"
        self.assertEqual(self._run_with([(2, b""), (2, err)]), ((2, err.decode()), 2, [False]))

    def test_run_never_retries_a_real_error_a_signal_or_another_tool(self):
        for rc, text, tool in ((2, b"x.c(1) : error C2059: syntax error\n", "cl"),
                               (2, b"x.c(1) : fatal error C1083: Cannot open include file: 'a.h': No such file or "
                                   b"directory\n", "cl"),
                               (-9, b"", "cl"), (0, b"", "cl"), (1, b"", "undname")):
            self.assertEqual(self._run_with([(rc, text)], tool=tool), ((rc, text.decode()), 1, [False]))
            self.assertEqual(self.health, 0)

    def test_server_answers(self):
        with mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=0)):
            self.assertTrue(msvc.server_answers({}))
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("wine", 120)):
            self.assertFalse(msvc.server_answers({}))

    def test_c2trace_uses_dynamic_add_vectored_exception_handler(self):
        src_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "c2trace.py")
        with open(src_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn('GetProcAddress(GetModuleHandleA("kernel32.dll"), "AddVectoredExceptionHandler")', txt)
        self.assertNotIn("AddVectoredExceptionHandler(1, fault_log)", txt)


if __name__ == "__main__":
    unittest.main()
