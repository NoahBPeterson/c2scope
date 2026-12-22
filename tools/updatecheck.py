#!/usr/bin/env python3
"""Tells the user of an old c2scope checkout how many commits it is behind the published one.

usage: uv run tools/updatecheck.py        (asks GitHub now and prints the answer)

Every tool that imports c2build (nearly all), callform.py and x360check.py run this at their start. When the checkout
is behind, a note goes to stderr: how many commits, the pull command, and what to rebuild after it (only what the
missing commits need). Nothing is ever updated by itself, and stdout and exit codes never change.

  - GitHub is asked at most once a day (once an hour after a failure, e.g. offline), with a time limit; the note is
    printed at most once an hour, and stops at once after a pull: the count is taken from the checkout as it is.
  - It is `git ls-remote`, and `git fetch` when there is something new, of the public repository. Nothing about you or
    your project is sent. The fetched commits go to refs/c2scope/upstream: no branch, remote or file of yours changes.
  - Silent when the directory is not a git checkout of c2scope (a copy, a zip), without git, and under CI.
  - C2SCOPE_NO_UPDATE_CHECK=1 turns it off. C2SCOPE_UPSTREAM=URL asks another repository (tests, mirrors).
State: work/update-check.json.
"""
import json, os, signal, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "https://github.com/NoahBPeterson/c2scope"
REF = "refs/c2scope/upstream"
DAY, HOUR = 86400, 3600
OFF = "C2SCOPE_NO_UPDATE_CHECK"


def git(root, *args, timeout=10):
    """git's stdout, or None when it fails or takes too long. No prompt in the terminal: the repository is public."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never",
               GIT_SSH_COMMAND="ssh -o BatchMode=yes")
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):        # set inside a git hook: another repository
        env.pop(k, None)
    cmd = ["git", "-C", root, "-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false"]
    try:
        with tempfile.TemporaryFile() as out:       # a file, not a pipe: a helper that outlives git cannot block us
            p = subprocess.Popen(cmd + list(args), stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                 env=env, start_new_session=os.name != "nt")
            try:
                p.wait(timeout)
            except BaseException as e:
                if os.name == "nt":
                    p.kill()
                else:
                    os.killpg(p.pid, signal.SIGKILL)                 # git and its network helper
                p.wait()
                if isinstance(e, subprocess.TimeoutExpired):
                    return None
                raise
            out.seek(0)
            return out.read().decode("utf-8", "replace") if p.returncode == 0 else None
    except OSError:
        return None


def _load(path):
    try:
        with open(path) as f:
            s = json.load(f)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path, state):
    """False when it cannot be written (a read-only checkout: then nothing is asked, or every run would ask)."""
    tmp = "%s.%d" % (path, os.getpid())
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def ask(root, url):
    """The published head's hash, its commits fetched when they are new here; None when it cannot be reached."""
    r = git(root, "ls-remote", url, "refs/heads/main", timeout=5)
    if not r or not r.split():
        return None
    tip = r.split()[0]
    if git(root, "rev-parse", "--verify", "-q", REF) != tip + "\n":
        git(root, "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", url,
            "+refs/heads/main:" + REF, timeout=30)
    return tip


def _dll_source(root, rev):
    t = git(root, "show", rev + ":tools/c2trace.py") or ""
    return t.partition("DLL_SRC = r'''")[2].partition("'''")[0]


def after(root, base):
    """The commands the missing commits make necessary once they are pulled."""
    files = (git(root, "diff", "--name-only", base, REF) or "").split("\n")
    out = []
    if "uv.lock" in files or "pyproject.toml" in files:
        out.append("uv sync")
    if any(f.startswith("tools/c2rs/") for f in files):
        out.append("cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    if "tools/c2trace.py" in files and _dll_source(root, base) != _dll_source(root, REF):
        out.append("C2_BUILD=<build> uv run tools/c2trace.py install     (each compiler you set up: the tracer DLL changed)")
    return out


def note(root, tip, url=URL):
    """The text for this checkout against the published head `tip`, or None when it has it (or is unrelated to it)."""
    if git(root, "merge-base", "--is-ancestor", tip, "HEAD") is not None:
        return None
    pull = "git -C %s pull %s main" % ('"%s"' % root if " " in root else root, url)
    who = "If you are an agent: tell your user; do not pull over their edits or in the middle of a run."
    if (git(root, "rev-parse", "--verify", "-q", REF) or "").strip() != tip:
        return "\n".join(["c2scope: a newer version is published (its commits could not be fetched, so not counted). "
                          "Update: " + pull, "  " + who])
    base = (git(root, "merge-base", "HEAD", REF) or "").strip()
    n = (git(root, "rev-list", "--count", "HEAD.." + REF) or "").strip()
    if not base or not n.isdigit() or n == "0":
        return None
    own = (git(root, "rev-list", "--count", REF + "..HEAD") or "0").strip()
    if own != "0":
        pull = pull.replace(" pull ", " pull --no-rebase ", 1)
    day = (git(root, "show", "-s", "--format=%cs", base) or "").strip()
    out = ["c2scope: this checkout is %s commit%s behind the published version (yours: %s, %s%s). Fixes and better "
           "answers may be missing." % (n, "" if n == "1" else "s", base[:8], day,
                                        "" if own == "0" else ", plus %s of your own" % own),
           "  update: " + pull]
    out += ["  then:   " + c for c in after(root, base)]
    out.append("  %s (%s=1 turns this off)" % (who, OFF))
    return "\n".join(out)


def check(root=ROOT, url=None, force=False, now=None):
    """The note to print now, or None."""
    if not os.path.exists(os.path.join(root, ".git")):      # a copy inside another repository is not a checkout
        return None
    url = url or os.environ.get("C2SCOPE_UPSTREAM") or URL
    now = now or time.time()
    path = os.path.join(root, "work", "update-check.json")
    s = _load(path)
    if s.get("url") != url:
        s = {"url": url}

    def due(key):                                           # a time in the future: the clock was set back
        t = s.get(key)
        return not isinstance(t, (int, float)) or not t - 60 <= now < t + (DAY if key == "asked" and s.get("ok") else HOUR)
    if force or due("asked"):
        s.update(asked=now, ok=False)
        if not _save(path, s) and not force:                # before asking: tools started together ask once
            return None
        tip = ask(root, url)
        if tip:
            s.update(tip=tip, ok=True)
        _save(path, s)
        if force and not tip:
            return "c2scope: %s could not be reached" % url
    if not s.get("tip") or not (force or due("told")):
        return None
    text = note(root, s["tip"], url)
    if text:
        s["told"] = now
        _save(path, s)
    return text


def at_start():
    """Called by the tools when they are imported. Acts once per command: not in the tools a tool starts, not for a
    program outside tools/ that imports one. No failure of the check may reach the tool."""
    if os.environ.get(OFF, "") not in ("", "0") or os.environ.get("CI") or os.environ.get("C2SCOPE_UPDATE_CHECKED"):
        return
    main = getattr(sys.modules.get("__main__"), "__file__", None)
    if not main or os.path.dirname(os.path.abspath(main)) != os.path.join(ROOT, "tools"):
        return
    os.environ["C2SCOPE_UPDATE_CHECKED"] = "1"
    try:
        text = check()
        if text:
            sys.stderr.write(text + "\n")
            sys.stderr.flush()
    except Exception:
        pass


if __name__ == "__main__":
    print(check(force=True) or "c2scope: this checkout has every published commit")
