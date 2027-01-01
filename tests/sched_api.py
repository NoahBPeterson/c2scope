"""The scheduler model of tools/c2rs/crates/sched as the tests reach it: one request per call to cli/api.rs (through
c2sched.call). Regions and functions are the dicts of a `c2sched_x64.py --export` file."""
import gzip
import json

import c2sched
import c2trace

PROLOG_MAX = 25
SYN_BASE = 0x1000
BND = {"19.29.30159-x64": 616, "19.38.33145-x64": 424}
_OPROWS = {}        # synthetic model opcodes of the exports loaded so far


def call(cmd, build=None, **args):
    return c2sched.request(build or c2trace.c2build.name(), cmd, args, _OPROWS or None)


def have_c2_1700():
    return call("have1700")


def load_export(path):
    with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
        _OPROWS.update(json.load(f).get("oprows") or {})
    return call("load_export", path=path)


def check(fns, show=10):
    ok, n, text = call("check", functions=fns)
    print(text, end="")
    return ok, n


def compare_dag(fns, alias=True):
    got = call("compare", functions=fns, alias="il" if alias == "il" else "logged" if alias else "guess")
    return got[0], got[1]


def simulate(region, breaks=False, model="k8", hold=False, edge_log=None, prolog_max=None):
    order, removed, added = call("simulate", region=region, model=model, breaks=breaks, hold=bool(hold), prolog=True,
                                 prolog_max=prolog_max)
    return order


def predict_dag(region, model):
    return {int(k): {"succ": v} for k, v in call("predict", region=region, model=model).items()}


def predict_edge_changes(region, model):
    """(removed, added) edges of simulating the predicted DAG."""
    removed, added = call("predict_sim", region=region, model=model)
    return [tuple(x) for x in removed], [tuple(x) for x in added]


def reginfo(r, build=None):
    got = call("reginfo", build, **({"names": [r]} if isinstance(r, str) else {"numbers": [r]}))
    return tuple(got[0])


def leaf(text, kind):
    reg, base, index, scale, pas, disp = call("leaf", text=text, kind=kind)
    return dict(reg=reg, base=base, index=index, scale=scale, pas=pas, disp=disp)


def kill_reg(r, bnd=424, names=False, build=None):
    return call("kill_reg", build, regs=[r], bnd=bnd, names=names)[0][0]


def fusible(op, srck, cc):
    return call("fusible", entry=dict(op=op, lex=0, srck=srck), cc=cc)


def atom_callbacks(entry):
    """(port, throughput, latency, unit) of one tuple."""
    return tuple(call("atom_callbacks", entry=dict(entry, op="", lex=0)))


def alias_il(fns):
    """(pas right, wrong, member right, wrong) of the IL's answers against the logged ones."""
    return tuple(call("alias_il", functions=fns))


def alias_synthetic(il, params, pairs):
    return call("alias_synthetic", il=il, params=params, pairs=pairs)
