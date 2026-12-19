#!/usr/bin/env python3
"""A git pre-push check for a checkout that also holds private files or history (install it once):

  printf '#!/bin/sh\\nexec python3 "%s" "$@"\\n' "$PWD/tools/prepush.py" > "$(git rev-parse --git-common-dir)/hooks/pre-push"
  chmod +x "$(git rev-parse --git-common-dir)/hooks/pre-push"

It refuses a push when
  * a pushed commit descends from a private root commit (`git config --add prepush.privateroot SHA`): history that
    must never leave this machine;
  * a line the push adds matches a pattern in the file `git config prepush.patterns` names (one regex per line,
    case-insensitive, `#` comments): private paths, names or hosts.
Without that configuration it checks nothing. `git push --no-verify` skips it.
"""
import os
import re
import subprocess
import sys

ZERO = "0" * 40


def git(*a):
    return subprocess.run(["git"] + list(a), capture_output=True, text=True, errors="replace").stdout


def main():
    roots = git("config", "--get-all", "prepush.privateroot").split()
    pfile = git("config", "--get", "prepush.patterns").strip()
    pats = []
    if pfile and os.path.isfile(pfile):
        pats = [re.compile(l.strip(), re.I) for l in open(pfile) if l.strip() and not l.lstrip().startswith("#")]
    bad = []
    for line in sys.stdin:
        parts = line.split()
        if len(parts) != 4:
            continue
        lref, lsha, rref, rsha = parts
        if lsha == ZERO:                            # a delete
            continue
        for r in roots:
            if subprocess.run(["git", "merge-base", "--is-ancestor", r, lsha]).returncode == 0:
                bad.append("%s: carries private history (descends from %s)" % (lref, r[:10]))
        if not pats:
            continue
        base = rsha
        if rsha == ZERO:                            # a new branch: what it adds over the remote's default branch
            up = git("rev-parse", "--abbrev-ref", "%s@{upstream}" % lref.replace("refs/heads/", "")).strip()
            base = git("merge-base", lsha, up or "refs/remotes/origin/HEAD").strip()
        args = ["diff", "--unified=0", "--no-color"] + ([base, lsha] if base else [git("hash-object", "-t", "tree",
                                                                                         "/dev/null").strip(), lsha])
        # gzip bundles are binary in a diff (a test bundle once carried a local include path in its cl flags):
        # the whole decompressed file of each one the push adds or changes
        import gzip
        for gz in git(*(args[:1] + ["--name-only", "--diff-filter=AM"] + args[3:])).split():
            if gz.endswith(".gz"):
                raw = subprocess.run(["git", "show", "%s:%s" % (lsha, gz)], capture_output=True).stdout
                try:
                    txt = gzip.decompress(raw).decode("utf-8", "replace")
                except OSError:
                    continue
                bad += ["%s (decompressed): %r" % (gz, m.group(0)) for p in pats for m in [p.search(txt)] if m]
        f = None
        for d in git(*args).splitlines():
            if d.startswith("+++ "):
                f = d[6:] if d.startswith("+++ b/") else d[4:]
            elif d.startswith("+") and not d.startswith("+++"):
                for p in pats:
                    m = p.search(d)
                    if m:
                        bad.append("%s: %r" % (f, m.group(0)))
    if bad:
        sys.stderr.write("pre-push: refused (tools/prepush.py)\n  " + "\n  ".join(sorted(set(bad))[:40]) + "\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
