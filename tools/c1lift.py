"""c1lift: the front-end writer (c1w, c1's lowering run backwards) on LIFTED IL, inside il2c_lift (L2C_C1W=1).

c1w reads IL in the shape c1 writes it (MscRVO): each `return` ends with a goto to one exit label at the end, single-
use values are temps (folded into the expression that reads them, E1+E4), and named things are variables. Lifted IL
(lift2il) is register-level: N, the normalisation, gives it that shape:
  - every OPRET is followed by `OPGOTO exit`, and the exit label ends the function (a void return is the goto
    alone: c1 writes no OPRET for it);
  - lift2il's register webs (tNNNN) stay temps: one defined once and read once folds into its reader when c1's
    evaluation order allows it (c1w.Writer.consume), else it is written as a local, as il2c_lift writes it today.
The class is c1w.Writer over il2c_lift.LiftEmitter: names, globals, callees and member stand-ins are the lifter's;
statements, folding and structure are c1w's. Anything c1w refuses raises, and il2c_lift keeps its own body.
"""
import os, re

import c1w
import il2c
import il2c_lift

EXIT = "ffffffe"


def normalise(il):
    """N: lifted IL lines in c1's MscRVO shape (see the module doc)."""
    out = []
    for l in il:
        if not l.startswith(("I ", "L ")):
            continue
        if l.startswith("I ") and l.split()[2] == "OPRET":
            if re.search(r"<-\s*\S", l.split("|", 1)[1].split(";")[0]):
                out.append(l)                       # (a void `return;` is only the goto)
            out.append("I %s OPGOTO 0 0 | <- s0:0 -> ; s0=L%s" % (l.split()[1], EXIT))
            continue
        out.append(l)
    out.append("L %s" % EXIT)
    return out


class C1Lift(c1w.Writer, il2c_lift.LiftEmitter):
    func_name = ""

    def __init__(self, il, params, ret, like):
        c1w.Writer.__init__(self, [l for l in il if l.startswith(("I ", "L "))], params, ret, False)
        for k in ("img", "lang_c", "od", "inl", "this_alias", "partial", "self_va", "ptypes"):
            if hasattr(like, k):
                setattr(self, k, getattr(like, k))
        self.gl = like.gl
        self.calls = like.calls

    def fval(self, tok, L, prec=0):
        """A global float operand is the lifter's (`*(float*)g_<va>`, declared in the unit), not c1w's by name."""
        t = c1w.strip_reg(tok)
        if re.match(r"^[?@][^:]*:[0-9a-f]+$", t) or (t.startswith("[") and re.search(r"[?@]", t)):
            return il2c_lift.LiftEmitter.rvalue(self, tok, L)
        return c1w.Writer.fval(self, tok, L, prec)

    def body(self):
        """c1w's items (statements with c1's folding and spellings), structured by il2c's structurer: lifted IL is
        in machine block order, which c1w's statement parser (c1's source order) does not take."""
        self.slot_groups()
        fin = self.values(self.items())
        if any(it[0] == "switch" for it in fin):
            raise c1w.Unsupported("switch")
        if self.flags:
            raise c1w.Unsupported("compare without branch")
        lines = il2c.structure(fin)
        decl = ["%s %s;" % (t, n) for n, t in self.decl.items() if n not in self.params and n != "this"]
        return "{\n" + "".join("    %s\n" % x for x in decl) + "".join("%s\n" % x for x in lines) + "}"


def body(il, params, ret, like):
    """(emitter, body text) from c1w, or None when c1w refuses (il2c_lift then writes its own)."""
    if os.environ.get("L2C_C1W") != "1":
        return None
    try:
        em = C1Lift(il, params, ret, like)
        text = em.body()
        if re.search(r"\bgoto\b", text):
            # machine block order (a branch back into a return block, ...) is not c1's source order: il2c_lift's
            # goto removal (degoto) handles it, c1w's loose parse does not
            raise c1w.Unsupported("goto in c1w's text")
        return em, text
    except Exception as ex:                          # (Unsupported, or a shape c1w's parser does not take)
        if os.environ.get("C1LIFT_DEBUG"):
            import traceback
            traceback.print_exc()
        like.c1w_refused = str(ex)[:120]
        return None
