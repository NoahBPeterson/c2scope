"""liftaudit.py: what the lifter does without saying so, per function: exceptions a `try: .. except Exception:` hides,
variants skipped because the lift took long (il2c_lift._late), first_form steps whose text _compiles turned down, and
every variant's text (lbench adds which of them cl refuses: `clerr`).

    L2C_AUDIT=DIR  tools/lbench.py run ..        one DIR/<va>.json.gz per function
    uv run tools/liftaudit.py DIR                the totals

lbench's lifting processes call install() before they import the lifter; its modules are then compiled with a note at
the top of each broad except clause.
"""
import ast, collections, gzip, importlib.machinery, importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
NOTES = []


def note(kind, where):
    ex = sys.exc_info()[1]
    tb, last = ex.__traceback__, ""
    while tb:
        last = "%s:%d" % (os.path.basename(tb.tb_frame.f_code.co_filename), tb.tb_lineno)
        tb = tb.tb_next
    NOTES.append([kind, where, type(ex).__name__, str(ex)[:160], last])


class _T(ast.NodeTransformer):
    def __init__(self, name):
        self.name = name

    def visit_ExceptHandler(self, n):
        self.generic_visit(n)
        if n.type is None or isinstance(n.type, ast.Name) and n.type.id == "Exception":
            c = ast.parse("__import__('liftaudit').note('exc', %r)" % ("%s:%d" % (self.name, n.lineno))).body
            for x in c:
                for y in ast.walk(x):
                    ast.copy_location(y, n)
            n.body = c + n.body
        return n


class _Loader(importlib.machinery.SourceFileLoader):
    def get_code(self, fullname):
        src = self.get_data(self.path)
        return compile(_T(os.path.basename(self.path)).visit(ast.parse(src)), self.path, "exec")


class _Finder:
    def find_spec(self, name, path=None, target=None):
        p = os.path.join(HERE, name + ".py")
        if "." in name or name == "liftaudit" or not os.path.exists(p):
            return None
        return importlib.util.spec_from_file_location(name, p, loader=_Loader(name, p))


def install():
    sys.meta_path.insert(0, _Finder())
    import il2c_lift as L
    late, comp = L._late, L._compiles

    def _late(limit=15):
        r = late(limit)
        if r:
            NOTES.append(["late", "il2c_lift.py:%d" % sys._getframe(1).f_lineno, limit, "", ""])
        return r

    def _compiles(t):
        r, v = comp(t), sys._getframe(1).f_locals
        c = getattr(v.get("fn"), "__code__", None)
        if not r or t != v.get("text"):
            NOTES.append(["refused" if not r else "step", "%s.%s:%d" % (
                os.path.basename(c.co_filename)[:-3], c.co_name, c.co_firstlineno) if c else "?", "", "", ""])
        return r
    L._late, L._compiles = _late, _compiles
    R = L.reloads                                  # unit()'s post(): which of its passes change anything

    def changed(n, f):
        def g(t, *a):
            x = f(t, *a)
            if x != t:
                NOTES.append(["post", n, "", "", ""])
            return x
        return g
    for n in ("selfsub registrar twice joinzero element ranges deadstores vtstores int64s empties muls sizes params").split():
        setattr(R, n, changed("reloads." + n, getattr(R, n)))


def save(va, secs, text, gv, err=None):
    d = os.environ["L2C_AUDIT"]
    os.makedirs(d, exist_ok=True)
    with gzip.open(os.path.join(d, va + ".json.gz"), "wt") as f:
        json.dump(dict(va=va, secs=round(secs, 1), notes=list(NOTES), err=err,
                       variants=gv[1] if gv else [["plain", text]]), f)
    NOTES.clear()


def main(d):
    c, rows = collections.defaultdict(set), 0
    ex = {}
    for n in sorted(os.listdir(d)):
        if not n.endswith(".json.gz"):
            continue
        rows += 1
        with gzip.open(os.path.join(d, n), "rt") as f:
            x = json.load(f)
        for kind, where, a, b, last in x["notes"]:
            k = (kind, where, str(a), last)
            c[k].add(x["va"])
            ex.setdefault(k, b)
    print(rows, "functions")
    for k, v in sorted(c.items(), key=lambda z: -len(z[1])):
        print("%5d  %-8s %-42s %-14s %-24s %s  %s" % (len(v), k[0], k[1], k[2], k[3], ex[k][:90], " ".join(sorted(v)[:3])))


if __name__ == "__main__":
    main(sys.argv[1])
