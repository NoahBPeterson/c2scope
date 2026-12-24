#!/usr/bin/env python3
"""ruletry.py: what a rewrite rule does to every function it fires on, scored against the originals.

usage: ruletry.py RUNDIR MODULE:FUNCTION[+MODULE:FUNCTION..].. --corpus FILE [--vas FILE] [--jobs 8] [--out FILE]

RUNDIR is an lbench.py run of the lifter (results.jsonl, src/VA.cpp). Each rule takes a unit's text (or, with a second
parameter, (text, ctx): ctx.img the image, ctx.va the function) and returns the new text, or None. Rules joined with + are
applied one after another. Per rule: the functions it changes, those that match after it and did not before, those that
matched and no longer do, and how many come closer or move away (inlinemine.distance: 4 for an instruction on one side
only, 1 for a register or a displacement). The first C++ is compiled again too, so both sides come from the same run.
"""
import argparse, collections, importlib, inspect, json, os, sys, types
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inlinemine


def rule(spec):
    fs = []
    for p in spec.split("+"):
        m, f = p.split(":")
        fs.append(getattr(importlib.import_module(m), f))

    def run(text, ctx):
        t, hit = text, False
        for f in fs:
            n = f(t, ctx) if len(inspect.signature(f).parameters) > 1 else f(t)
            if n and n != t:
                t, hit = n, True
        return t if hit else None
    return run


def _one(a):
    row, x, specs = a
    import lbench
    S = inlinemine._S
    out = dict(va=row["va"], was=x["status"], got={})
    try:
        text = open(os.path.join(S["dir"], "src", row["va"] + ".cpp")).read().rstrip("\n")
        ctx = types.SimpleNamespace(img=lift_image(), va=int(row["va"], 16), flags=x["flags"])
        new = {}
        for s in specs:
            try:
                t = rule(s)(text, ctx)
            except Exception as ex:
                import traceback
                out["got"][s] = ["RULE", traceback.format_exc()[-400:]]
                continue
            if t and t != text:
                new[s] = t
        if not new:
            return out
        d = os.path.join("/tmp", "ruletry%d" % os.getpid())
        os.makedirs(d, exist_ok=True)
        vers = lbench._Versions((row, (os.path.join(d, row["va"] + ".cpp"), x["flags"], ""), None, "rt"), S["img"])
        try:
            vers.texts.fetch([text] + list(new.values()))
            res = {}
            for t in dict.fromkeys([text] + list(new.values())):
                obj_err = None
                if vers.texts.got.get(t, (1, ""))[0] is None:
                    obj_err = next((l for l in (vers.texts.got[t][1] or "").splitlines() if " error " in l), "?")[-160:]
                res[t] = inlinemine.trial(vers, t, row) or ("CLERR", obj_err)
            out["base"] = res[text]
            for s, t in new.items():
                out["got"][s] = list(res[t])
        finally:
            vers.close()
    except Exception:
        import traceback
        out["error"] = traceback.format_exc()[-500:]
    return out


def lift_image():
    S = inlinemine._S
    if "eimg" not in S:
        import w8_emit
        S["eimg"] = w8_emit.Image(S["image"])
    return S["eimg"]


def _init(path, rundir):
    import corpus as corpusmod
    os.environ["CCACHE"] = "0"
    c = corpusmod.Corpus(path)
    inlinemine._S.update(img=c.image(), dir=rundir, image=c.head["image"])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("rundir"); p.add_argument("rules", nargs="+"); p.add_argument("--corpus", required=True)
    p.add_argument("--vas"); p.add_argument("--jobs", type=int, default=8); p.add_argument("--out"); p.add_argument("--c2", default="15.00")
    a = p.parse_args(argv)
    os.environ.setdefault("C2_BUILD", "15.00.30729.1")
    import corpus as corpusmod
    rows = {r["va"]: r for r in corpusmod.Corpus(a.corpus).rows}
    want = set(open(a.vas).read().split()) if a.vas else None
    todo = []
    for l in open(os.path.join(a.rundir, "results.jsonl")):
        x = json.loads(l)
        if x["c2"] == a.c2 and "/Od" not in x["flags"] and x["va"] in rows and (want is None or x["va"] in want) and \
                os.path.exists(os.path.join(a.rundir, "src", x["va"] + ".cpp")):
            todo.append((rows[x["va"]], x, a.rules))
    with ProcessPoolExecutor(a.jobs, initializer=_init, initargs=(a.corpus, a.rundir)) as ex:
        res = list(ex.map(_one, todo, chunksize=4))
    print("%d functions, %d errors %s" % (len(res), sum("error" in r for r in res), [r["error"] for r in res if "error" in r][:1]))
    for s in a.rules:
        hit = [r for r in res if s in r["got"]]
        ok = [r for r in hit if r["got"][s][0] not in ("CLERR", "RULE") and r["base"][0] != "CLERR"]
        g = [r["va"] for r in ok if r["got"][s][0] == "MATCH" and r["base"][0] != "MATCH"]
        lost = [r["va"] for r in ok if r["got"][s][0] != "MATCH" and r["base"][0] == "MATCH"]
        d = {r["va"]: r["got"][s][1] - r["base"][1] for r in ok if r["base"][0] != "MATCH"}
        print("%s\n  fires %d, gains %d, loses %d; closer %d, same %d, further %d (sum %d); does not compile %d, failed %d" % (
            s, len(hit), len(g), len(lost), sum(v < 0 for v in d.values()), sum(v == 0 for v in d.values()),
            sum(v > 0 for v in d.values()), sum(d.values()), sum(r["got"][s][0] == "CLERR" for r in hit),
            sum(r["got"][s][0] == "RULE" for r in hit)))
        print("  gained:", " ".join(g), "\n  lost:", " ".join(lost))
        o = sorted(d, key=d.get)
        print("  most closer:", " ".join("%s:%d" % (v, d[v]) for v in o[:8]), "\n  most further:", " ".join("%s:%d" % (v, d[v]) for v in o[::-1][:8]))
        near = sorted((r["got"][s][1], r["va"]) for r in ok if r["got"][s][0] != "MATCH")[:12]
        print("  nearest after:", " ".join("%s:%d" % (v, k) for k, v in near))
        bad = [r["got"][s][1] for r in hit if r["got"][s][0] in ("CLERR", "RULE")]
        if bad:
            print("  e.g.", bad[0])
    if a.out:
        with open(a.out, "w") as f:
            for r in res:
                f.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main()
