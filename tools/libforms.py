"""libforms.py: the dictionary of library algorithms the lifter knows by what they do (il2c_lift._settled, /O2).

A library's templates (a vector's insertion, ..) are compiled into every project that uses them, once per element type.
cl inlines their helpers, and what the lift writes for them has the right effects and the wrong shape: which registers cl
picks depends on where the library's inline functions begin and end. An entry looks at the evaluated tree of a lifted
function (vecinsert.Eval: values, not text), finds the parts an algorithm has, and writes the function again as the
library does, with inline functions that take the element's size and members from the code.

An entry is a module with rewrite(text, ctx) -> the unit or None and why(text) -> what was not understood; ctx has the
image (img), the function's address (va) and its flags. Whether one pays is measured over any run of lbench:

    uv run tools/ruletry.py RUNDIR libforms:rewrite --corpus CORPUS       # fires, gains, loses, closer, further

and what to write next is found over a project with source by tools/inlinemine.py (which inline functions its matched
functions call, and what is left of each in the lift). L2C_LIBFORMS=0 turns all of it off, L2C_VECINSERT=0,
L2C_VECONE=0, L2C_VECRANGE=0 and L2C_HASHINS=0 one entry.
"""
import os
import types

import hashins
import vecinsert
import vecone
import vecrange

ON = os.environ.get("L2C_LIBFORMS", "1") == "1"
ENTRIES = (("vecinsert", vecinsert), ("vecone", vecone), ("vecrange", vecrange), ("hashins", hashins))


def rewrite(text, ctx=None):
    """The unit written as the first algorithm that is recognised in it, or None."""
    if not ON:
        return None
    for _name, entry in ENTRIES:
        x = entry.rewrite(text, ctx) if entry.ON else None
        if x and x != text:
            return x
    return None


def first(text, img, va, flags=None):
    return rewrite(text, types.SimpleNamespace(img=img, va=va, flags=flags))
