"""tools/updatecheck.py on throwaway repositories (no network)."""
import os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import updatecheck as U

T0 = 1_800_000_000


def g(d, *a):
    return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c",
                           "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull] + list(a),
                          check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(shutil.which("git"), "no git")
class UpdateCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.up, self.me = (os.path.join(self.tmp.name, x) for x in ("up", "me"))
        os.mkdir(self.up)
        g(self.up, "init", "-q")
        g(self.up, "checkout", "-q", "-b", "main")
        self.commit("tools/c2trace.py", "DLL_SRC = r'''one'''\nx = 1\n")
        g(self.tmp.name, "clone", "-q", self.up, self.me)

    def commit(self, name, text, d=None):
        p = os.path.join(d or self.up, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        g(d or self.up, "add", name)
        g(d or self.up, "commit", "-q", "-m", "c")

    def check(self, t=0, **k):
        return U.check(self.me, self.up, now=T0 + t, **k)

    def test_counts_and_stops_after_a_pull(self):
        self.commit("a/x", "1")
        self.commit("a/x", "2")
        remote = g(self.me, "rev-parse", "origin/main")
        t = self.check()
        self.assertIn("is 2 commits behind", t)
        self.assertNotIn("then:", t)                            # nothing to rebuild
        self.assertEqual(g(self.me, "rev-parse", "origin/main"), remote)
        self.assertEqual(g(self.me, "status", "--short", "--untracked-files=no"), "")
        self.assertIsNone(self.check(60))                       # told less than an hour ago
        self.assertIn("is 2 commits behind", self.check(3700))
        g(self.me, "pull", "-q", self.up, "main")
        self.assertIsNone(self.check(7400))

    def test_asks_once_a_day(self):
        self.assertIsNone(self.check())
        self.commit("a/x", "1")
        self.assertIsNone(self.check(80000))
        self.assertIn("is 1 commit behind", self.check(90000))

    def test_names_only_the_rebuilds_needed(self):
        self.commit("tools/c2trace.py", "DLL_SRC = r'''one'''\nx = 2\n")
        self.assertNotIn("install", self.check(force=True))
        self.commit("tools/c2trace.py", "DLL_SRC = r'''two'''\nx = 2\n")
        self.commit("tools/c2rs/a.rs", "1")
        self.commit("uv.lock", "1")
        t = self.check(force=True)
        for x in ("c2trace.py install", "cargo build", "uv sync"):
            self.assertIn(x, t)

    def test_own_commits(self):
        self.commit("mine/x", "1", self.me)
        self.assertIsNone(self.check())
        self.commit("a/x", "1")
        t = self.check(force=True)
        self.assertIn("is 1 commit behind", t)
        self.assertIn("plus 1 of your own", t)

    def test_unreachable_is_silent_and_retried_in_an_hour(self):
        self.commit("a/x", "1")
        away = self.up + "-away"
        os.rename(self.up, away)
        self.assertIsNone(self.check())
        os.rename(away, self.up)
        self.assertIsNone(self.check(60))
        self.assertIn("is 1 commit behind", self.check(3700))

    def test_a_copy_inside_another_repository_is_silent(self):
        d = os.path.join(self.me, "vendor")
        os.mkdir(d)
        self.assertIsNone(U.check(d, self.up, now=T0))


if __name__ == "__main__":
    unittest.main()
