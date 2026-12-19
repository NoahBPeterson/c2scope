#!/usr/bin/env python3
"""dsfix: a cheap model fixes c2 drafts that judge.py says do something else. Local; the model runs nothing.

usage: dsfix.py ROWS.tsv [--model deepseek/deepseek-v4.1-flash-1214] [--provider NAME] [--rounds 4]
                [--jobs 3] [--log work/dsfix/LOG.jsonl] [--keep]

ROWS.tsv: c2judge.py lines (va, module, symbol, bucket, verdict, reason). Per function, up to --rounds times: the
model gets the function's C, the original's disassembly, our compile's listing of it and the judge's divergence,
and answers with one replacement definition in a ```c block. This script puts it in src/c2/<module>.c, refuses
inline assembly (C only), builds the module with tools/ltcg.py (/LTCG, local wine), judges it again
(c2judge's settings) and sends the outcome back. The best version is kept (MATCH, then EQUIVALENT, then the
smallest aligned diff), and only if it does not cost any other function of the module its MATCH; otherwise the
file is put back. Functions of one module run one after another (they share the file).

The key is read from ~/.openrouter_key (never printed). The first request of a function goes to OpenRouter's
routing (or --provider); its later rounds are pinned to the host that answered (no fallbacks). Every request's token counts and cost are logged.
"""
import argparse, collections, itertools, json, os, re, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2judge, judge

ROOT = c2judge.ROOT
ASM = re.compile(r"__declspec\s*\(\s*naked\s*\)|\b__asm\b|\b_emit\b")
SYSTEM = """You fix decompiled C functions of Microsoft's c2.dll (VS2005 cl 14.00 back end) so that cl 14.00
/O2 /Gr /LTCG compiles them to the original machine code, or at least to code that behaves the same.
Rules: write C only (no __asm, no __declspec(naked), no _emit, no inline machine code). Keep the function's name,
calling convention and parameter list unless the original clearly has a different parameter count. Use only the
types, fields, macros and functions the given source already uses (the rest of the module is not shown and must
still compile). Answer with one ```c block holding the complete replacement definition of the function (leading
comment lines allowed), then at most three sentences on what you changed. When the attempt showed you something
about how cl 14.00 turns C into code that the notes below don't already say (a source shape and the code it gives),
add one line starting `CODEGEN:` stating it with the function's address; these are added to the notes."""
_CG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "codegen.md")
if os.path.exists(_CG):                               # the project's notes on cl 14.00's code generation: read first
    SYSTEM += "\n\nThe project's notes on cl 14.00's code generation (docs/codegen.md):\n\n" + open(_CG, encoding="utf-8").read()


def api(key, model, provider, messages):
    body = {"model": model, "messages": messages, "temperature": 0.2, "usage": {"include": True}}
    if provider:
        body["provider"] = {"order": [provider], "allow_fallbacks": False}
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                return json.load(r)
        except Exception as e:                       # rate limits, timeouts: back off
            err = str(e)
            if hasattr(e, "read"):                   # an HTTP error's body says why (never the key)
                try:
                    err += " " + e.read()[:300].decode("utf-8", "replace")
                except Exception:
                    pass
            if out_of_credit(err):
                break
            time.sleep(10 * (attempt + 1))
    return {"error": err}


def out_of_credit(err):
    """HTTP 402 (the account's credit) or 403 for a spending limit (the key's own monthly limit)."""
    err = str(err or "")
    return "402" in err or ("403" in err and "limit" in err.lower())


def find_def(text, name):
    """(start, end) of the definition of function `name` (its signature line through the closing brace)."""
    m = re.search(r"(?m)^[^\s;#/{}][^\n;#/={}]*\b%s\s*\([^;{]*\)\s*\{" % re.escape(name), text)  # column 0:
    # `if (NAME(x)) {` inside another function is a call
    if not m:
        return None
    k, depth = text.index("{", m.start()), 0
    while k < len(text):
        c = text[k]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return m.start(), k + 1
        k += 1
    return None


def build_status(mod, va, tag):
    """Module MATCH set and this function's row after an LTCG build (None if the build fails)."""
    env = dict(os.environ, C2_BOX="0", MSVC_REMOTE="0")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "ltcg.py"), "c2.dll", "src/c2/%s.c" % mod,
                        "--all-internal", "--tag", tag], cwd=ROOT, env=env, capture_output=True, text=True)
    rows, me = {}, None
    for l in r.stdout.splitlines():
        p = l.split()
        if len(p) > 2 and re.fullmatch(r"[0-9a-f]{8}", p[0]):
            rows[p[0]] = "MATCH" if p[2] == "MATCH" else int(p[p.index("aligned") + 1]) if "aligned" in p else 10 ** 6
            if p[0] == va:
                me = l.strip()
    if not rows:
        return None, None, (r.stdout + r.stderr)[-1500:]
    return {k for k, v in rows.items() if v == "MATCH"}, (rows.get(va), me), None


_SIG15 = {}


def ret_type(sym):
    """judge.returns of 15.00's C++ name of the function (a C name has no return type)."""
    if not _SIG15:
        for l in open(os.path.join(ROOT, "work", "index", "15.00.30729.1", "c2.dll.csv"), encoding="latin-1"):
            n = l.rstrip("\n").rsplit(",", 1)[-1]
            if n.startswith("?") and "@@Y" in n:
                _SIG15.setdefault(n[1:n.index("@")], n)
    return judge.returns(_SIG15.get(re.sub(r"^[@_]|@\d+$", "", sym), ""))


def static_breaks(sym):
    """Names made static in src/c2 that another non-probe .c file calls: the whole-c2 link would lose them."""
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "static_xref.py")], capture_output=True,
                       text=True, cwd=ROOT)
    name = re.sub(r"^[@_]|@\d+$", "", sym)
    return [l for l in r.stdout.splitlines() if l.split(" ", 1)[0] == name]


def judge_one(mod, sym, va, work):
    asm = judge.compile_listing(os.path.join(ROOT, "src", "c2", mod + ".c"), None, c2judge.FLAGS, work)
    if not re.search(r"(?m)^%s\s+PROC\b" % re.escape(sym), open(asm, errors="replace").read()):
        # a plain compile inlines a static function into its only caller; the /LTCG probe (built just before this,
        # tag dsfix_<va>) keeps it as c2.dll does, so judge that build's listing instead
        import c2fltcg
        d = os.path.join(ROOT, "work", "ltcg", "dsfix_%s" % va)
        alt = os.path.join(work, "%s_ltcg.asm" % mod)
        if os.path.exists(os.path.join(d, "probe.dll")):
            c2fltcg.write_listing(os.path.join(d, "probe.dll"), os.path.join(d, "probe.map"), alt, zero_relocs=True)
            asm = alt
    env = dict(os.environ, JUDGE_CONV=os.path.join(ROOT, "work", "ltcgconv", "c2.dll.json"), JUDGE_LTCG="1")
    pubs = os.path.join(ROOT, "work", "port1500", "pubs14.txt")      # c2.dll 14.00's public names: anchor pairings
    if os.path.exists(pubs) and "JUDGE_SYMBOLS" not in env:
        env["JUDGE_SYMBOLS"] = pubs
    am = os.path.join(ROOT, "work", "c2judge", "argmap.json")   # callees' proven register order (argmap.py)
    if os.path.exists(am) and "JUDGE_ARGMAP" not in env:
        env["JUDGE_ARGMAP"] = am
    if ret_type(sym):
        env["JUDGE_RETURNS"] = ret_type(sym)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "judge.py"), "--listing", asm, "--func", sym,
                        "--asm-vs", os.path.join(ROOT, "work", "c2judge", "orig", va + ".s")],
                       capture_output=True, text=True, env=env, cwd=ROOT, timeout=600)
    last = (r.stdout.strip().splitlines() or r.stderr.strip().splitlines() or ["ERROR: none"])[-1]
    if last.startswith("MISMATCH") and "fa(" in last:   # a frame slot as memory (a local's address escapes):
        r2 = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "judge.py"), "--listing", asm, "--func", sym,
                             "--asm-vs", os.path.join(ROOT, "work", "c2judge", "orig", va + ".s"), "--frame-objects"],
                            capture_output=True, text=True, env=env, cwd=ROOT, timeout=600)   # only escaped objects
        l2 = (r2.stdout.strip().splitlines() or r2.stderr.strip().splitlines() or ["ERROR: none"])[-1]
        if l2.startswith("EQUIVALENT"):
            return "EQUIVALENT (frame objects): " + l2.split(":", 1)[1].strip(), asm
        if l2.startswith("MISMATCH"):
            return "MISMATCH (frame objects): " + l2.split(":", 1)[1].strip(), asm
    return last, asm


def our_listing(asm, sym):
    import c2trace
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, sym)
    lines = [l for l in text[i:j].splitlines() if l.strip() and not l.startswith(";")]
    return "\n".join(lines[:400])


def score(st):
    """Sort key, higher is better: MATCH, then EQUIVALENT, then a smaller aligned diff."""
    row, verdict = st
    return (row == "MATCH", proven(verdict), -(row if isinstance(row, int) else 10 ** 6))


def derive(mod, sym, va, work):
    """c2force --ltcg on the current source: (exit, bdiff, directives text or None). exit 0 / 7: the forced code is
    the original's (7: a REVIEW, see c2force.md "Return values"; the caller reads it as solved only with exit 0)."""
    orig = os.path.join(ROOT, "work", "c2judge", "orig", va + ".s")
    keep = os.path.join(work, "derive")
    dirs, js = os.path.join(work, "derive.c2force"), os.path.join(work, "derive.json")
    for x in (dirs, js):
        if os.path.exists(x):
            os.remove(x)
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "c2force.py"), "src/c2/%s.c" % mod, "--func", sym,
                        "--asm-vs", orig, "--keep", keep, "--ltcg", "--budget", "900", "--jobs", "1",
                        "--write-directives", dirs, "--json", js, "--", "/MD", "/Gy", "/Gr", "/TC"],
                       cwd=ROOT, env=dict(os.environ, C2_BOX="0", MSVC_REMOTE="0"), capture_output=True, text=True)
    j = json.load(open(js)) if os.path.exists(js) else {}
    txt = open(dirs).read() if os.path.exists(dirs) else None
    return p.returncode, j.get("bdiff"), txt, j.get("verdict")


def proven(verdict):
    """An EQUIVALENT that did not pair register arguments in an unknown order."""
    return verdict.startswith("EQUIVALENT") and "unproven" not in verdict


def solved(row, verdict, forced):
    return row == "MATCH" or proven(verdict) or forced


OUT_OF_CREDIT = threading.Event()   # HTTP 402 or a key limit's 403: no function is started or marked after it


def fix_one(a, key, r, lock, logf, spent):
    va, mod, sym = r[0], r[1], r[2]
    name = re.sub(r"^[@_]|@\d+$", "", sym)
    path = os.path.join(ROOT, "src", "c2", mod + ".c")
    orig_text = open(path, encoding="latin-1").read()
    span = find_def(orig_text, name)
    if not span:
        return dict(va=va, sym=sym, result="no definition found")
    base_match, base_row, err = build_status(mod, va, "dsfix_%s" % va)
    if base_match is None:
        return dict(va=va, sym=sym, result="base build fails")
    work = os.path.join(ROOT, "work", "dsfix", va)
    os.makedirs(work, exist_ok=True)
    verdict, asm = judge_one(mod, sym, va, work)
    best = (base_row[0], verdict)
    best_text, best_listing, best_rowline = orig_text, our_listing(asm, sym), base_row[1]
    forced, derived_at = None, set()
    orig_s = open(os.path.join(ROOT, "work", "c2judge", "orig", va + ".s")).read()
    sig = ""
    sig15 = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "c2sigs.py"), mod], capture_output=True,
                           text=True, cwd=ROOT).stdout
    m = re.search(r"/\* %s .*?\*/\n([^\n]*)" % va, sig15)
    if m:
        sig = m.group(1)
    hist = [dict(round=0, row=base_row[0], verdict=verdict[:200])]
    cost = 0.0
    tried = []                                        # earlier sessions' outcomes, told to the next one
    lessons = []                                      # CODEGEN: lines, for docs/codegen.md

    def try_derive(row, text):
        nonlocal forced
        if forced or not isinstance(row, int) or row > a.derive_at or hash(text) in derived_at:
            return None
        derived_at.add(hash(text))
        ex, bd, dtext, v = derive(mod, sym, va, work)
        hist.append(dict(derive=ex, bdiff=bd, verdict=v))
        if ex == 0 and dtext:
            forced = dtext
        return ex, bd, v

    if not solved(best[0], best[1], forced):
        try_derive(best[0], best_text)
    rnd = 0
    for sess in (itertools.count() if a.sessions == 0 else range(a.sessions)):   # 0: until solved (or the budget)
        if solved(best[0], best[1], forced) or spent[0] >= a.budget_usd:
            break
        cur_text = best_text
        sp = find_def(cur_text, name)
        note = ""
        if tried:
            note = ("\nEarlier attempts (other sessions) got no further than this version; what they tried: %s. Try a "
                    "different idea.\n" % "; ".join(tried[-3:]))
        msgs = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": "Function %s (original at 0x%s, module %s.c).\n15.00's prototype (C++ "
                 "types, for reference): %s\n\nOur current C:\n```c\n%s\n```\n\nThe original's disassembly:\n```\n%s```"
                 "\n\nOur compile's listing of it:\n```\n%s\n```\n\nThe LTCG build: %s\nThe equivalence judge: %s\n%s"
                 % (sym, va, mod, sig or "unknown", cur_text[sp[0]:sp[1]], orig_s, best_listing, best_rowline,
                    best[1], note)}]
        host = a.provider                             # one host per session: the first answer's, then pinned
        said = ""
        for k in range(max(0, a.rounds - a.prior[va]) if a.sessions == 1 else a.rounds):
            if spent[0] >= a.budget_usd:
                break
            rnd += 1
            resp = api(key, a.model, host, msgs)
            if not host and resp.get("provider"):
                host = resp["provider"]
            u = resp.get("usage") or {}
            c = float(u.get("cost") or 0)
            cost += c
            with lock:
                spent[0] += c
                logf.write(json.dumps(dict(va=va, session=sess, round=rnd, provider=resp.get("provider"), usage=u,
                                           error=resp.get("error"))) + "\n")
                logf.flush()
            if "choices" not in resp:
                hist.append(dict(round=rnd, error=str(resp.get("error"))[:200]))
                if out_of_credit(resp.get("error")):        # out of credit: stop everything, mark nothing
                    OUT_OF_CREDIT.set()
                    with open(path, "w", encoding="latin-1") as f:
                        f.write(best_text)                 # the best version so far stays, not a candidate
                    raise RuntimeError("OpenRouter: out of credit or over the key's limit")
                break
            ans = resp["choices"][0]["message"]["content"] or ""
            msgs.append({"role": "assistant", "content": ans})
            said = re.sub(r"```.*?```", "", ans, flags=re.S).strip()[:200]
            lessons.extend(x.strip() for x in re.findall(r"^\s*CODEGEN:(.*)$", ans, re.M))
            m = re.search(r"```c\s*\n(.*?)```", ans, re.S)
            if not m:
                msgs.append({"role": "user", "content": "No ```c block found. Answer with the full definition in one."})
                continue
            code = m.group(1).strip("\n")
            if ASM.search(code):
                msgs.append({"role": "user", "content": "Rejected: inline assembly is not allowed. C only."})
                hist.append(dict(round=rnd, result="asm rejected"))
                continue
            sp = find_def(cur_text, name)
            new_text = cur_text[:sp[0]] + code + cur_text[sp[1]:]
            with open(path, "w", encoding="latin-1") as f:
                f.write(new_text)
            if static_breaks(sym):                    # other files call it: static in the module probe only (bitvect.h)
                sp2 = find_def(new_text, name)
                new_text = (new_text[:sp2[0]] + re.sub(r"\bstatic\b", "PROBE_STATIC", new_text[sp2[0]:sp2[1]], count=1) +
                            new_text[sp2[1]:])
                with open(path, "w", encoding="latin-1") as f:
                    f.write(new_text)
            mt, row, err = build_status(mod, va, "dsfix_%s" % va)
            if mt is None:
                msgs.append({"role": "user", "content": "It does not compile:\n```\n%s\n```\nFix it." % err[-1200:]})
                hist.append(dict(round=rnd, result="build failed"))
                with open(path, "w", encoding="latin-1") as f:
                    f.write(cur_text)
                continue
            lost = sorted(base_match - mt)
            verdict, asm = judge_one(mod, sym, va, work)
            hist.append(dict(round=rnd, row=row[0], verdict=verdict[:200], lost=lost))
            cur_text = new_text
            if not lost and score((row[0], verdict)) > score(best):
                best, best_text, best_listing, best_rowline = (row[0], verdict), new_text, our_listing(asm, sym), row[1]
            if not lost and solved(row[0], verdict, None):
                break
            dv = try_derive(row[0], new_text) if not lost else None
            if forced:
                best_text = new_text                  # the forced match is of this source
                break
            fb = "The LTCG build now: %s\nThe equivalence judge: %s\n" % (row[1], verdict)
            if dv:
                fb += ("c2force (the compiler's register / order choices forced to the original's) ends %s with %s "
                       "bytes still differing: the rest is the source's.\n" % (dv[2], dv[1]))
            if lost:
                fb += "This made other functions of the module stop matching: %s. Do not change what they depend on.\n" \
                      % ", ".join(lost)
            fb += "Our compile's listing now:\n```\n%s\n```\nImprove it; answer with the full definition again." % \
                  our_listing(asm, sym)
            msgs.append({"role": "user", "content": fb})
        tried.append(said or "no explanation")
        if forced:
            break
    with open(path, "w", encoding="latin-1") as f:
        f.write(best_text)
    if forced:
        with open(os.path.join(ROOT, "src", "c2", "forced", va + ".c2force"), "w") as f:
            f.write("# %s %s (src/c2/%s.c): a forced match under /LTCG (dsfix: a source fix, then c2force --ltcg).\n"
                    "# Replay: uv run tools/c2force.py src/c2/%s.c --func %s --asm-vs ORIG.s --ltcg --directives "
                    "src/c2/forced/%s.c2force -- /MD /Gy /Gr /TC\n%s" % (va, sym, mod, mod, sym, va, forced))
    status = "MATCH" if best[0] == "MATCH" else "FORCED" if forced else \
        "EQUIVALENT" if proven(best[1]) else "open"
    if lessons:
        with lock:
            with open(os.path.join(os.path.dirname(a.log), "codegen_lessons.jsonl"), "a") as f:
                f.write(json.dumps(dict(va=va, sym=sym, status=status, lessons=lessons)) + "\n")
    return dict(va=va, sym=sym, bucket=r[3], before=hist[0], status=status,
                best=dict(row=best[0], verdict=best[1][:120]), changed=best_text != orig_text, rounds=hist,
                cost=round(cost, 5))


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("rows")
    ap.add_argument("--model", default="deepseek/deepseek-v4.1-flash-1214")
    ap.add_argument("--provider", help="pin one OpenRouter provider (default: OpenRouter's routing)")
    ap.add_argument("--rounds", type=int, default=4, help="model answers per session")
    ap.add_argument("--sessions", type=int, default=1, help="fresh conversations per function (0: until solved or the budget), each from the best "
                    "version so far, until it is solved (MATCH, EQUIVALENT or a forced match)")
    ap.add_argument("--derive-at", type=int, default=30, help="a version within N aligned bytes gets a c2force --ltcg "
                    "derive; exit 0 is a forced match (its directives go to src/c2/forced/<va>.c2force)")
    ap.add_argument("--budget-usd", type=float, default=1e9, help="stop starting model requests past this spend")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--log", default=os.path.join(ROOT, "work", "dsfix", "requests.jsonl"))
    ap.add_argument("--out", default=os.path.join(ROOT, "work", "dsfix", "results.jsonl"))
    a = ap.parse_args()
    key = open(os.path.expanduser("~/.openrouter_key")).read().strip()
    rows = [l.rstrip("\n").split("\t") for l in open(a.rows) if l.strip()]
    os.makedirs(os.path.dirname(a.log), exist_ok=True)
    lock, logf, outf = threading.Lock(), open(a.log, "a"), open(a.out, "a")
    spent = [0.0]
    if os.path.exists(a.log):                          # a restart: the budget counts what earlier runs spent
        for l in open(a.log):
            try:
                spent[0] += float((json.loads(l).get("usage") or {}).get("cost") or 0)
            except ValueError:
                pass
    if os.path.exists(a.out):                          # and skips what they solved
        done = {json.loads(l)["va"] for l in open(a.out) if l.strip() and
                json.loads(l).get("status") in ("MATCH", "FORCED", "EQUIVALENT")}
        rows = [r for r in rows if r[0] not in done]
    a.prior = collections.Counter()                    # tries already made per function (every request log here):
    for f in sorted(os.listdir(os.path.dirname(a.log))):   # they count toward --rounds
        if f.endswith(".jsonl") and "request" in f:
            for l in open(os.path.join(os.path.dirname(a.log), f)):
                try:
                    d = json.loads(l)
                    if not d.get("error"):                 # a request that got no answer is not a try
                        a.prior[d["va"]] += 1
                except (ValueError, KeyError):
                    pass
    by_mod = {}
    for r in rows:
        by_mod.setdefault(r[1], []).append(r)

    def run_mod(rs):
        out = []
        for r in rs:
            if OUT_OF_CREDIT.is_set():
                break
            try:
                res = fix_one(a, key, r, lock, logf, spent)
            except Exception as e:
                if OUT_OF_CREDIT.is_set():                 # its source is left as it was; nothing is recorded
                    print("# %s: stopped, out of credit" % r[0], flush=True)
                    break
                res = dict(va=r[0], sym=r[2], result="error: %s" % e)
            with lock:
                outf.write(json.dumps(res) + "\n")
                outf.flush()
                print(json.dumps({k: res.get(k) for k in ("va", "sym", "bucket", "status", "before", "best", "changed", "cost",
                                                          "result")}), flush=True)
            out.append(res)
        return out
    with ThreadPoolExecutor(a.jobs) as ex:
        allr = [x for rs in ex.map(run_mod, by_mod.values()) for x in rs]

    print("# %d functions: %s, cost $%.4f" % (len(allr), dict(collections.Counter(x.get("status") or x.get("result")
                                                                              for x in allr)), spent[0]))


if __name__ == "__main__":
    main()
