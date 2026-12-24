#!/usr/bin/env python3
"""liftrun.py CORPUS.jsonl (--va VA,VA .. | --vas FILE) --out DIR [--jobs N] [--versions N] [--runs N]

Does the lifted C++ do what the original does? ilcheck.py asks that of the lifted IL; this asks it of the end of the way:
each function is lifted to C++ (il2c_lift.py), compiled with its row's compiler and flags, and the new machine code runs
beside the original's in two Unicorn machines from the same made-up states.

    uv run tools/liftrun.py work/corpus/mb.jsonl --va 00401000,00402210 --out work/lr
    uv run tools/liftrun.py ... --texts T.json      {"VA": "C++ text"}: judge these texts in place of the lifter's

It needs a Python with unicorn, capstone and pefile (`uv sync --extra liftcheck`, or LIFTCHECK_PYTHON). DIR gets
units.jsonl (the original's facts, sources and objects) and out.jsonl (one verdict a line).

How it works. The object file is loaded beside the image with its relocations resolved: FUN_xxxxxxxx, g_xxxxxxxx and
ga_xxxxxxxx are the original's addresses, imports its import table, and the few library functions the C++ names (memcpy,
fmod, _ftol2 ..) are done here for both sides. Memory is ilcheck's: a pure function of (seed, address, calls so far), so
every address is readable and what nothing wrote may change at a call. A call into other code does not run: both sides
get the same made-up result. States that reach new branches of the original are kept and varied (its constants, and the
two sides of its compares made equal or one apart), so most of its code is reached.

What is compared, at every call and at the return:
    - which function is called, `this`, the stack arguments, and how much the callee pops;
    - every store outside the own frame since the last call, by its final value: the order of stores is free;
    - the returned value (as wide as the function's type says), the callee-saved registers, the bytes `ret` removes;
    - words the original puts into a frame object whose address a callee gets and never reads itself ("pointee"): only
      the callee can want them, so they must be at the same place in ours.
Two addresses in the frames always count as equal, floating values may be a rounding apart, a pointer to our own copy of
a string is the same as one to the original's, and a frame word the original never set matches anything. A narrow
argument is compared in the bytes its type has.
A function that returns an object through a hidden pointer is compared in that object only at its return (who fills it
between two calls is not seen). A constructor called alone by a stand-in class's `new` returns its object, for both.

Verdicts: agrees; agrees in part (more of the runs could not be judged than could); wrong after null (every difference
comes after the original read through a null pointer, where it would have crashed: cl leaves out `if (p)` after `*p`, so
look at one before calling it a bug; `null` counts them); wrong (kind, msg, and `seed` / `ov`,
the state that shows it); not judged (nj: why); cl error; refused / error (no C++). `ins_run` of `nins` instructions of
the original ran. a piece: the row is no function (an exception handler, a funclet: part of another). `stub`: {callee: registers}, a
callee's body in our unit that leaves registers alone the original's changes (stubregs.py). `rounding`: differing runs left out because the original differs from itself there when its floating
instructions round another way; `place`: the same, with its frame at another address. `unread`: stack arguments that differ where the callee's own code
never looks (an empty object passed by value; past the byte it reads): not compared; every other argument is, also where
the callee's code does not tell. `wild`: differing runs left out because a made-up pointer had hit code or our object
before the difference. `soft`: runs that differ only in what a callee is taken to store into a frame object ("member": words beside an object
given away that ours has elsewhere, where the original may read the word itself: a local of its own, or a member).

What it cannot see: code no run reached; a store both to and from the frame that no callee gets; the order of independent
stores and what another thread or a trap handler would see of it; the unwind side of an EH frame (states, funclets,
what is destroyed when a callee throws); a frame address passed on wrongly (one local's for another's) when neither side
puts anything in it; a value only a callee's effect on a frame object brings (its stores there are made up, the same
for both sides); arguments the C++ has too many for a callee that cleans nothing. It is a test, not a proof.
"""
import collections, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

# ---- 1. the C++ and its object (needs the compiler; no unicorn) -------------------------------------------------------
_G = {}


class Late(BaseException):
    """the time a function may take is up (not an Exception: the rules' `except Exception` would take it)"""


def _versions(lf, text, n):
    """[(name, text)] of the unit's first answer and up to n - 1 of its other versions"""
    vs = getattr(lf, "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants", None) or [("plain", text)]
    out, seen = [], set()
    for name, t in [(vs[0][0] if vs[0][1] == text else "plain", text)] + list(vs):
        if t not in seen:
            seen.add(t)
            out.append((name, t))
    return out[:n]


def _texts(v, r, forms):
    """[(name, form, text)], the lifter, why the first form is not the lifter's usual one. A form over the time limit or
    refused is left out; the last reason is raised when none is there."""
    import signal
    import corpus, il2c_lift, ilexport as E
    va, out, first, why, own = int(v, 16), [], None, None, {}
    for f in forms:
        if out and not _G["all"]:                              # (the forms are tried in turn: the first that gives a text)
            break
        n0, _G["n"] = _G["n"], _G["n"] if f != "general" else 1
        il2c_lift._SOFAR[0], il2c_lift.FIRST[0] = None, _G["n"] == 1
        signal.setitimer(signal.ITIMER_VIRTUAL, _G["seconds"])
        try:
            text, lf = il2c_lift.runnable(E.img, va, r["size"], corpus.unpack(r["mask"]), r["flags"], form=f)
            out += [(name, lf.form, t) for name, t in _versions(lf, text, _G["n"])]
            first, why = first or lf, why or lf.form_why
            own.update(getattr(lf, "own_words", None) or {})
        except Late as e:
            got = il2c_lift._SOFAR[0]
            if f != "general" and got and got[0] == va and got[1]:
                out += [(name, "source", t) for name, t in list(got[1])[:_G["n"]]]
            why = e = Exception("lifting takes over %d s" % _G["seconds"])
        except Exception as e:
            if hasattr(e, "parent"):
                raise
            why = e if why is None else why
        finally:
            signal.setitimer(signal.ITIMER_VIRTUAL, 0)
            _G["n"] = n0
    if not out:
        raise why
    return out, first, why, own


def _lifted(v):
    """one function: ilexport's facts plus `cpp`: [{name, form, src}], the texts written"""
    import signal
    import ilexport as E, w8_emit, il2c_lift
    r = E.rows[v]
    base = dict(va=v, size=r["size"], status=r["status"], c2=r["c2"], flags=r["flags"], nins=0)
    lf, why, own = None, None, {}
    try:
        w8_emit.MASKS = _G["masks"]
        if v in _G["texts"]:
            vs = [("given", "given", _G["texts"][v])]
        else:
            vs, lf, why, own = _texts(v, r, _G["forms"] or il2c_lift.forms(E.img, int(v, 16), r["size"])[_G["second"]:])
        signal.setitimer(signal.ITIMER_VIRTUAL, _G["seconds"])
        o = dict(base, **E.one(v))
    except Late:
        return dict(base, error="lifting takes over %d s" % _G["seconds"])
    except Exception as e:
        if hasattr(e, "parent") or str(e).startswith("EH funclet"):
            return dict(base, piece=str(e)[:120])
        return dict(base, refused="%s: %s" % (type(e).__name__, str(e)[:120]))
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
    if why is not None:
        o["form_why"] = str(why)[:200]
    # ("xmm0d", a double there: two words)
    o["own_words"] = {str(a): [w for y in x for w in ([y[:4], y[:4] + "+"] if y[:3] == "xmm" and y[4:] else [y])] for a, x in own.items()}
    # what each function called here reads of its stack arguments, by its own code ({argument: bytes}; not known: left out)
    import calleefacts
    o["reads"] = {}
    for a in set(re.findall(r"OPCALL .*?<- \?FUN_([0-9a-f]{8})@@", "\n".join(o["il"]) if isinstance(o.get("il"), list) else o.get("il") or "")):
        z = calleefacts.facts(E.img, int(a, 16))["sizes"]
        if z is not None:
            o["reads"][a] = {str(k): n for k, n in z.items()}
    # and which registers each function with a body in our unit changes in the original (stubregs.py)
    o["mods"] = {}
    for a in {a for _n, _f, t in vs for a in re.findall(r"(?m)^[^\n;]*noinline\)[^\n;{]*\bFUN_([0-9a-f]{8})\(", t)} - {v}:
        z = calleefacts.facts(E.img, int(a, 16))
        o["mods"][a] = sorted({"eax", "ecx", "edx"} & z["mod"]) if not z["lost"] else ["eax", "ecx", "edx"]
    o["cpp"], live = [], set()
    if "il" in o:
        il2c_lift.dead_slot_stores(o["il"].split("\n") if isinstance(o["il"], str) else o["il"], live)
    o["live"] = sorted(int(a, 16) for a in live)                       # stores to a frame slot that some path reads again
    o["objs"] = sorted({x["off"] for x in (getattr(lf, "eh", None) or {}).get("states", ()) if x["kind"] == "local" and x["off"] < 0})
    for k, (name, form, t) in enumerate(vs):
        p = os.path.join(_G["dir"], "%s.%d.cpp" % (v, k))
        with open(p, "w") as f:
            f.write(t + "\n")
        o["cpp"].append(dict(name=name, form=form, src=p))
    return o


def _make(vs):
    """(worker) some functions lifted, their texts compiled together"""
    import signal
    import clbatch

    def late(*_a):
        raise Late()
    signal.signal(signal.SIGVTALRM, late)
    out = [_lifted(v) for v in vs]
    todo = [(o, x) for o in out for x in o.get("cpp", ())]
    done = clbatch.compile_many([(x["src"], flags_alone(o["flags"]), "lr_%s_%s" % (_G["tag"], os.path.basename(x["src"])[:-4])) for o, x in todo])
    for (o, x), (obj, log) in zip(todo, done):
        if obj:
            x["obj"] = x["src"][:-4] + ".obj"
            with open(obj, "rb") as f, open(x["obj"], "wb") as g:
                g.write(f.read())
        else:
            x["err"] = next((l.split(": ", 1)[-1].strip()[:160] for l in (log or "").splitlines() if " error " in l), "cl failed")
    return out


def make(corp, vas, d, jobs=3, n=1, seconds=60, texts=None, forms=None):
    """VAs -> d/units.jsonl"""
    import corpus, lbench, subprocess
    rows = {r["va"]: r for r in corpus.Corpus(corp).rows}
    by = collections.defaultdict(list)
    for v in vas:
        if v in rows:
            by[lbench.c2_name(rows[v]["c2"])].append(v)
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, "units.jsonl")
    with open(out, "w") as f:
        for build, vs in sorted(by.items()):          # a compiler build is a process's: one child for each
            job = os.path.join(d, "make_%s.json" % build)
            with open(job, "w") as g:
                json.dump(dict(corp=corp, vas=vs, dir=d, jobs=jobs, n=n, seconds=seconds, texts=texts or {}, forms=forms, out=out + "." + build), g)
            subprocess.run([sys.executable, os.path.abspath(__file__), "_make", job], check=True, env=dict(os.environ, C2_BUILD=build))
            f.write(open(out + "." + build).read())
            os.remove(out + "." + build)
    return out


def _make_build(job):
    """(child) the rows of one compiler build"""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor, as_completed
    from concurrent.futures.process import BrokenProcessPool
    j = json.load(open(job))
    import corpus, ilexport as E
    E.CORPUS = j["corp"]
    E.init(os.environ["C2_BUILD"])
    _G.update(dir=j["dir"], n=j["n"], seconds=j["seconds"], texts=j["texts"], forms=None if j["forms"] in (None, "first", "both", "second") else [j["forms"]], all=j["forms"] == "both",
              second=j["forms"] == "second", tag="_".join(os.path.normpath(j["dir"]).split(os.sep)[-2:]),
              masks={int(r["va"], 16): corpus.unpack(r["mask"]) for r in E.c.rows})
    vs = sorted(j["vas"], key=lambda v: -E.rows[v]["size"])        # (the long ones first and alone)
    big = [[v] for v in vs if E.rows[v]["size"] > 1500]
    small = vs[len(big):]
    n = max(1, min(16, len(small) // (4 * j["jobs"])))
    todo = big + [small[k::(len(small) + n - 1) // n] for k in range((len(small) + n - 1) // n)]
    jobs, lost = j["jobs"], []
    with open(j["out"], "w") as f:
        while todo or lost:
            # (new processes now and then: what they remember of the image grows. A process that dies, short of memory mostly,
            # takes its pool with it: the batches it left are done again, in the end one function at a time)
            now, one = todo[:32 * jobs] or lost[:1], not todo
            todo, lost, done = (todo[len(now):], lost, set()) if not one else ([], lost[1:], set())
            try:
                with ProcessPoolExecutor(1 if one else jobs, mp_context=multiprocessing.get_context("fork"), initializer=_little) as ex:
                    fs = {ex.submit(_make, q): k for k, q in enumerate(now)}
                    for x in as_completed(fs):
                        f.write("".join(json.dumps(o) + "\n" for o in x.result()))
                        f.flush()
                        done.add(fs[x])
            except BrokenProcessPool:
                left = [[v] for k, q in enumerate(now) if k not in done for v in q]
                if one:
                    r = E.rows[now[0][0]]
                    f.write(json.dumps(dict(va=now[0][0], size=r["size"], status=r["status"], c2=r["c2"], flags=r["flags"], nins=0,
                                            error="lifting ends the process")) + "\n")
                else:
                    lost += left


def _little():
    """(a lifting process) no more than 5 GB: what needs more is reported, not killed"""
    import resource
    if sys.platform != "darwin":
        resource.setrlimit(resource.RLIMIT_AS, (5 << 30, 5 << 30))


# ---- 2. two machines side by side (needs unicorn, capstone, pefile) ---------------------------------------------------
# where our object lies in the second machine: no address of an image, a made-up pointer or the stack is there
OBJ, OBJN = 0x68000000, 0x400000
WINDOW = 0x100                                       # how far past a frame address given to a callee its object may reach
CDECL = "strlen strcmp memcmp memcpy memmove memset wcslen sqrt fabs floor ceil sin cos tan atan atan2 exp log log10 pow fmod asin acos abs".split()


def _side(image):
    """the classes of the second half, made once ilcheck is there (it reads ILCHECK_IMAGE when it is imported)"""
    os.environ["ILCHECK_IMAGE"] = image
    import math, struct
    import capstone, pefile
    import ilcheck as K
    from coff import Object
    from unicorn import UcError, UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED
    import unicorn.x86_const as U
    M32 = K.M32
    UNSET4 = struct.pack("<I", 0x2BADF00C)
    UNSET = 0x2BADF00C                                 # a frame word nothing wrote
    frame = lambda a: K.FLO <= a < K.FHI

    def val(*a):
        """a made-up dword, never an address of the frame or of our object: only one side would have something there"""
        v = K.val(*a)
        return v ^ 0x40000000 if frame(v) or OBJ <= v < OBJ + OBJN else v

    class Mem(K.Mem):
        """ilcheck's made-up memory with some words chosen (`ov`: (address, calls so far) -> value; ("r", call) -> result),
        a frame word nothing wrote the same everywhere, and the object's own sections as they are"""
        def __init__(s, img, seed, ov, side):
            s.side, s.lost, s.orig, s.null_at = side, set(), False, None
            K.Mem.__init__(s, img, seed)
            s.ov, s.side, s.asked, s.uninit, s.old, s.by, s.loose = ov, side, [], [], {}, {}, set()

        @property
        def wild(s):
            return s.wild_at is not None

        @wild.setter
        def wild(s, on):
            """(wild_at: how many calls had been made when it happened)"""
            s.wild_at = (s.__dict__.get("wild_at") if s.__dict__.get("wild_at") is not None else len(s.side.ev)) if on else None

        def base(s, a, g):
            if a < 0x1000:
                return 0x31000000 + (K.mix(s.seed, a) % 0x100000 & ~3)
            if OBJ <= a < OBJ + OBJN:
                return int.from_bytes(s.side.data(a, 4), "little")
            ro = s.img.dword(a)
            if ro and not ro[1]:
                return ro[0]
            if K.FLO <= a < K.ESP0:
                s.uninit.append(a)
                return UNSET
            if s.orig and frame(a) and a >= s.side.above:       # (a made-up count led far past the frame and the arguments: its
                s.wild = True                                     # callers' words, which lie elsewhere under the C++'s frame)
            if frame(a):
                a -= s.side.moved                              # (the arguments are the same words wherever the frame lies)
            else:
                for k in range(g, 0, -1):
                    if K.mix(s.seed, a, k, 7) % 3 == 0:
                        return s.pick((a, k))
            if ro and ro[0] and (a, 0) not in s.ov:
                s.asked.append(((a, 0), ro[0]))
                return ro[0]
            return s.pick((a, 0))

        def pick(s, q):
            v = s.ov[q] if q in s.ov else val(s.seed, *q)
            s.asked.append((q, v))
            return v

        def byte(s, a):
            x = s.w.get(a)
            if x is not None and not frame(a) and x[1] != s.g:
                d = a & ~3
                for k in range(s.g, x[1], -1):
                    if K.mix(s.seed, d, k, 7) % 3 == 0:
                        return (s.pick((d, k)) >> (8 * (a & 3))) & 255
            return K.Mem.byte(s, a)

        def rd(s, a, n):
            if s.lost and any((a + k) & M32 in s.lost for k in range(n)):
                s.wild = True
            if a < 0x1000 and s.orig and s.null_at is None:    # the original would have crashed; cl leaves out a test for null
                s.null_at = len(s.side.ev)                     # after such a read
            if n <= 16:
                return K.Mem.rd(s, a, n)
            # (a library function's block, page by page: only one instruction's access over a page's end is astray)
            return b"".join(K.Mem.rd(s, q & M32, min(a + n, (q | 0xfff) + 1) - q) for q in [a] + list(range((a | 0xfff) + 1, a + n, 0x1000)))

        def wr(s, a, b, flt=False):
            if len(b) > 16:
                at = 0
                while at < len(b):
                    n = min(0x1000 - (a + at & 0xfff), len(b) - at)
                    s.wr1((a + at) & M32, b[at:at + n], flt)
                    at += n
            else:
                s.wr1(a, b, flt)

        def wr1(s, a, b, flt):
            if not frame(a):
                for k in range(len(b)):
                    t = (a + k) & M32
                    if t not in s.log and t not in s.old and t >= 0x1000:
                        s.old[t] = s.byte(t)
            was = s.wild_at
            K.Mem.wr(s, a, b, flt)
            if a + len(b) <= 0x1000:                           # (dropped, on both sides: astray only once it is read back)
                s.wild_at = was
                s.lost.update(range(a, a + len(b)))
            if not frame(a):
                for k in range(len(b)):
                    s.by[(a + k) & M32] = (a, len(b))
                    (s.loose.add if len(b) >= 4 and b[k & ~3:(k & ~3) + 4] == UNSET4 else s.loose.discard)((a + k) & M32)

        def segment(s):
            """the stores since the last call: (those that change something, all, address -> the store it belongs to, the
            addresses that got a word nothing set)"""
            x, o, by, u = s.log, s.old, s.by, s.loose
            s.log, s.old, s.by, s.loose = K.Seg(), {}, {}, set()
            return {a: v for a, v in x.items() if o.get(a) != v}, x, by, u

        def result(s, g):
            _a, _d, f = K.result(s.seed, g)
            a, d = val(s.seed, g, 1), val(s.seed, g, 2)
            a = s.ov.get(("r", g), a)
            s.asked.append((("r", g), a))
            return a, d, f

        def remains(s, g, j, o):
            """what the g-th callee stores at +o of the frame object its argument j points to"""
            q = ("w", g, j, o)
            v = s.ov[q] if q in s.ov else val(s.seed, g, j, o, 9)
            s.asked.append((q, v))
            return v

    XMM = [getattr(U, "UC_X86_REG_XMM%d" % q) for q in range(8)]

    class Code:
        """what one of the two machines runs: the bytes ilcheck's decoders index as img.mem[a - img.base]"""
        def __init__(s, img, side):
            s.img, s.base, s.size, s.secs, s.side = img, img.base, img.size, img.secs, side
            s.mem = s

        def __getitem__(s, k):
            a = s.base + k
            if OBJ <= a < OBJ + OBJN:
                return s.side.data(a, 1)[0]
            return s.img.mem[k] if 0 <= k < s.img.size else 0

        def dword(s, a):
            return s.img.dword(a)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    REG = {n: getattr(U, "UC_X86_REG_" + n.upper()) for n in "eax ecx edx ebx esp ebp esi edi ax cx dx bx sp bp si di al cl dl bl ah ch dh bh".split()}
    FPW = ("fst", "movss", "movlp", "movhp", "movup", "movap", "cvt")

    class Side(K.Asm):
        def __init__(s, img):
            K.Asm.__init__(s, img)
            s.orig, s.img, s.blob, s.kind, s.ext = img, Code(img, s), b"", {}, {}
            s.tsc, s.vtables, s.live, s.weak, s.dead = set(), set(), set(), 0, set()
            s.room, s.level, s.probe, s.none, s.framed, s.espst, s.gone, s.wpc = {}, 0, False, set(), set(), set(), set(), getattr(s, "wpc", {})
            s.edges, s.cmps, s.pairs, s.dirty, s.coarse, s.moved = None, {}, [], [], 0, 0       # (edges: the original's side only)

        def data(s, a, n):
            o = a - OBJ
            return bytes(s.blob[o:o + n]).ljust(n, b"\0")

        # -- the object
        def load(s, obj):
            """our object at OBJ, its relocations resolved: FUN_ / g_ names to the original's addresses, the rest to
            made-up ones (s.ext: address -> name)"""
            s.names, s.ext, s.syms, s.kind, s.names_at, s.framed = {}, {}, {}, {}, {}, set()
            blob, at = bytearray(), {}
            for k, sec in enumerate(obj.sections):
                if sec["name"].startswith((".debug", ".drectve")):
                    continue
                blob += bytes(-len(blob) % 16)
                at[k] = OBJ + len(blob)
                blob += sec["data"] or b""
            blob += bytes(-len(blob) % 16)
            addr = {}
            ext = OBJ + 0x200000
            for i, (sec, val) in obj.where.items():
                n = obj.names[i]
                if n.startswith("@") and n[1:5] in ("comp", "feat"):
                    continue
                if sec is not None:
                    addr[i] = at.get(sec, 0) + val
                    if not n.startswith((".", "$")) and sec in at:
                        s.syms.setdefault(n, addr[i])
                        s.names_at.setdefault(addr[i], n)
                    continue
                a = s.known(n)
                if a is None and 0 < val < 0x100000:                       # a common symbol: zeroed memory of its own
                    a = OBJ + len(blob)
                    blob += bytes((val + 15) & ~15)
                if a is None:
                    a = s.names.get(n)
                    if a is None:
                        ext += 0x100
                        a = ext
                        s.ext[a] = n
                s.names[n] = addr[i] = a
            for k, sec in enumerate(obj.sections):
                if k not in at:
                    continue
                for off, i, typ in sec["relocs"]:
                    p = at[k] - OBJ + off
                    if typ in (6, 0x14):
                        v = int.from_bytes(blob[p:p + 4], "little") + addr[i] - (OBJ + p + 4 if typ == 0x14 else 0)
                        blob[p:p + 4] = (v & M32).to_bytes(4, "little")
            if len(blob) > 0x200000:
                raise K.NotJudged("the object is too big")
            s.blob, s.clean = blob, bytes(blob)
            s.vtables = {a for n, a in s.syms.items() if n.startswith("??_7")}
            s.quiet = True
            s.uc.mem_write(OBJ, s.clean)
            try:
                s.uc.ctl_flush_tb()
            except AttributeError:
                pass

        def known(s, n):
            """the original's address of an outside symbol of the unit"""
            if re.match(r"\?\?[01][A-Z]\d*_[0-9a-f]{8}@@", n):     # a stand-in class's constructor: named after the unit
                return None
            m = re.search(r"(?:FUN\w*?|g|ga)_([0-9a-f]{8})(?![0-9a-f])", n) or re.search(r"_([0-9a-f]{8})(?![0-9a-f])", n)
            if m:
                return int(m.group(1), 16)
            m = re.match(r"__imp_[_@]?(\w+?)(?:@\d+)?$", n)
            return IMPORTS.get(m.group(1)) if m else None

        # -- hooks
        def what(s, a):
            """'fp' (stores a floating value), 'lock', 'fs' or '' for the instruction at a"""
            k = s.kind.get(a)
            if k is None:
                i = next(md.disasm(bytes(s.img[a - s.img.base + q] for q in range(15)), a), None)
                m, o = (i.mnemonic, i.op_str) if i else ("", "")
                if m == "rdtsc":
                    s.tsc.add(a)
                k = "lock" if m.startswith("lock") or m == "rdtsc" or m in ("xadd", "cmpxchg") or m == "xchg" and "[" in o else \
                    "fs" if "fs:" in o else "fp" if m.startswith(FPW) or m == "movsd" and "xmm" in o else ""
                s.kind[a] = k
                s.len[a] = i.size if i else 1
                if m in ("cmp", "test") and s.edges is not None and all(q.type != capstone.x86.X86_OP_REG or i.reg_name(q.reg) in REG
                                                                         for q in i.operands):
                    s.kind[a] = k = k or "cmp"
                    s.cmps[a] = (m == "test" and i.op_str.split(", ")[0] == i.op_str.split(", ")[1], i.operands[0].size, [
                        ("i", q.imm) if q.type == capstone.x86.X86_OP_IMM else ("r", REG[i.reg_name(q.reg)]) if q.type == capstone.x86.X86_OP_REG
                        else ("m", REG.get(i.reg_name(q.mem.base) if q.mem.base else 0), REG.get(i.reg_name(q.mem.index) if q.mem.index else 0),
                              q.mem.scale, q.mem.disp) for q in i.operands])
                if k == "fs":
                    s.fsw[a] = m.startswith("mov") and o.startswith("dword ptr fs:")
                if m == "sub" and o.startswith("esp, ") and i.operands[1].type == capstone.x86.X86_OP_IMM:
                    s.room[a] = i.operands[1].imm
                if m == "mov" and o.endswith("], esp"):
                    s.espst.add(a)
                if "[esp + e" in o or " + esp" in o:                            # (an index into a frame array)
                    s.framed.add(a)
            return k

        def on_code(s, uc, a, n, u):
            if s.quiet:
                return
            s.steps += 1
            s.cur = a
            if a == s.native:
                s.native = None
                e = uc.reg_read(U.UC_X86_REG_ESP)
                if e < s.level or s.probe:
                    (s.starts if e < s.level else s.none).add(s.level)     # (__chkstk made room: what stood there is another
                    s.probe = True                             # object; room for nothing: all of it is)
            if s.steps > K.MAXSTEP:
                s.why = "steps"
                uc.emu_stop()
                return
            if s.own(a):
                s.seen.add(a)
                if s.edges is not None:
                    s.edges.add((s.last, a))
                s.last = a
                s.runs[a] = s.runs.get(a, 0) + 1
            elif s.native is None or a == K.RET:
                s.why, s.pc = "stop", a
                uc.emu_stop()
                return
            if s.what(a) == "lock" and s.skip != a:
                s.why, s.pc = "lock", a
                uc.emu_stop()
            elif s.kind[a] == "fs" and s.fsw.get(a):
                e = uc.reg_read(U.UC_X86_REG_ESP)
                if e not in s.eh:
                    s.eh.append(e)
            elif a in s.room:                                  # (room on the stack: what was there before is nobody's)
                e = uc.reg_read(U.UC_X86_REG_ESP)
                s.gone.update(s.wid[k] for k in range(e - min(s.room[a], 0x1000), e, 4) if s.wid.get(k))
            elif s.kind[a] == "cmp" and s.runs.get(a, 0) < 4:
                s.compared(a)

        def compared(s, a):
            """(the original's side) what a compare looks at: a state is steered by making the two equal, or one apart"""
            zero, n, ops = s.cmps[a]
            v = []
            for o in ops:
                if o[0] == "i":
                    x = o[1]
                elif o[0] == "r":
                    x = s.uc.reg_read(o[1])
                else:
                    x = o[4] + (s.uc.reg_read(o[1]) if o[1] else 0) + (s.uc.reg_read(o[2]) * o[3] if o[2] else 0)
                    if OBJ <= x & M32 < OBJ + OBJN:
                        return
                    k = len(s.m.uninit)
                    x = int.from_bytes(s.m.rd(x & M32, n), "little")
                    del s.m.uninit[k:]
                v.append(x & ((1 << 8 * n) - 1))
            x, y = v[0], 0 if zero else v[1]
            s.pairs.append((x, y, n))
            s.edges.add(("cmp", a, (x > y) - (x < y), (K.sx(x, n) > K.sx(y, n)) - (K.sx(x, n) < K.sx(y, n))))

        def on_read(s, uc, acc, a, n, v, u):
            if s.quiet or s.m is None:
                return
            if not s.blob and OBJ <= a < OBJ + OBJN:            # (a made-up pointer that happens to be our object's place)
                s.m.wild = True
            if a == 0 and s.what(s.cur) == "fs":                # (fs:[0], the list of exception registrations)
                uc.mem_write(0, struct.pack("<I", s.fs0))
                return
            if s.cur in s.framed and not frame(a):              # (the index a made-up word: no array is that long)
                s.m.wild = True
            if frame(a):
                for k in range(n):
                    w = s.wid.get(a + k)
                    if w:
                        s.rid.add(w)
            if not OBJ <= a < OBJ + OBJN and n <= 16:
                u0 = len(s.m.uninit)
                o = a - s.orig.base                             # (the runtime library's own variables: as the image has them)
                lib = s.native is not None and 0 <= o <= s.orig.size - n and not any(a + j in s.m.w for j in range(n))
                try:
                    uc.mem_write(a, bytes(s.orig.mem[o:o + n]) if lib else s.m.rd(a, n))
                except UcError:
                    pass
                if a + n > OBJ and len(s.m.uninit) > u0:
                    s.unread += [(q, len(s.ev), s.below(q)) for q in s.m.uninit[u0:]]

        def below(s, q):
            """{address: calls made} of the dwords right under q this function itself stored"""
            r = {}
            while len(r) < 16 and q - 4 in s.m.w and s.wid.get(q - 4):
                q -= 4
                r[q] = s.m.w[q][1]
            return r

        def on_write(s, uc, acc, a, n, v, u):
            if s.quiet or s.m is None or OBJ <= a < OBJ + OBJN:
                return
            if a == 0 and s.what(s.cur) == "fs":
                s.fs0 = v & M32
                return
            if a < 0x1000 and s.m.orig and s.m.null_at is None and s.what(s.cur) != "fs":
                s.m.null_at = len(s.ev)
            b = (v & ((1 << 8 * n) - 1)).to_bytes(n, "little")
            if s.orig.base <= a < s.orig.base + s.orig.size and not s.writable(a):      # a stray pointer into the code
                s.m.wild = True
                s.dirty.append((a, n))
            fp = s.what(s.cur) == "fp"
            if fp:
                s.fpvals.setdefault(b[:4], set()).add(b)
                s.inf = s.inf or n == 4 and v & 0x7FFFFFFF == 0x7F800000
                if n >= 8:
                    s.fpvals.setdefault(b[4:8], set()).add(b)
            if frame(a):
                s.nw += 1
                s.wpc[s.nw] = s.cur
                if s.cur in s.live:
                    s.plain.add(s.nw)
                for k in range(n):
                    s.wid[a + k] = s.nw
            wild, keep = s.m.wild_at, s.kind.get(s.cur) == "fs"
            s.m.wr(a, b, fp)
            if keep:
                s.m.wild_at = wild

        def clock(s):
            s.ticks += 1
            for q, r in enumerate((U.UC_X86_REG_EAX, U.UC_X86_REG_EDX)):
                s.uc.reg_write(r, K.mix(s.seed, s.ticks, 77 + q) & M32)

        # -- a run
        def go(s, start, end, seed, mem, own, site):
            """from start to the return. own(a): this side's code; site(k, target, last): what the k-th call is (None: a
            helper that runs as it is). Events: ("call", target, this, words, stores, pointers), ("ret", ..), ("trap",)"""
            uc, s.m, s.own, s.seen, s.steps, s.runs = s.uc, mem, own, set(), 0, {}
            ev, s.pend, s.native, s.last, s.cur, s.skip = [], None, None, None, start, None
            s.ev, s.wid, s.rid, s.nw, s.eh, s.fpvals, s.unread, s.esc, s.odd, s.fsw = ev, {}, set(), 0, [], {}, [], [], {}, getattr(s, "fsw", {})
            s.len = getattr(s, "len", {})
            s.pairs, s.ticks, s.seed, s.plain, s.fs0, s.wpc, s.inf, s.gone = [], 0, seed, set(), M32, {}, False, set()
            for a, n in s.dirty:
                uc.mem_write(a, bytes(s.orig.mem[a - s.orig.base:a - s.orig.base + n]))
                uc.ctl_remove_cache(a & ~15, (a & ~15) + 32)   # (or the changed code goes on being run)
            s.dirty = []
            if s.edges is not None:
                s.edges = set()
            s.quiet = True
            if s.blob:
                uc.mem_write(OBJ, s.clean)
            s.regs0 = {k: v & ~3 for k, v in K.regs0(seed).items()}
            for k, v in s.regs0.items():
                uc.reg_write(K.REGS[k], v)
            for r, v in ((U.UC_X86_REG_ESP, K.ESP0), (U.UC_X86_REG_EFLAGS, 0x202), (U.UC_X86_REG_FPCW, (0x27F, 0x7F, 0xA7F, 0x47F, 0x87F)[s.coarse]), (U.UC_X86_REG_FPTAG, 0xFFFF),
                         (U.UC_X86_REG_FPSW, 0), (U.UC_X86_REG_MXCSR, (0x1F80, 0x7F80, 0x5F80, 0x3F80, 0x5F80)[s.coarse])):
                uc.reg_write(r, v)
            mem.w.update({K.ESP0 + k: (x, 0) for k, x in enumerate(struct.pack("<I", K.RET))})
            uc.mem_write(K.ESP0, struct.pack("<I", K.RET))
            # (the floats it is given in xmm registers: the same words on both sides)
            s.xmm0 = {x[:4]: int.from_bytes(struct.pack("<d" if x[:4] + "+" in s.given else "<f", K.xmm0(seed, x[:4])), "little")
                      for x in s.given if x[:3] == "xmm"}
            if not s.blob:
                for x, v in s.xmm0.items():
                    uc.reg_write(XMM[int(x[3])], v)
            s.top = K.ESP0 - 4 * len(s.regs_in)
            if s.regs_in:                                     # (its register arguments below the stack's words, the return under them)
                for k, x in enumerate([K.RET] + [s.regs0[r] if r[:3] != "xmm" else s.xmm0[r[:4]] >> 32 * (r[4:] == "+") & M32
                                                 for r in s.regs_in]):
                    mem.w.update({s.top + 4 * k + z: (y, 0) for z, y in enumerate(struct.pack("<I", x & M32))})
                    uc.mem_write(s.top + 4 * k, struct.pack("<I", x & M32))
                uc.reg_write(U.UC_X86_REG_ESP, s.top)
            s.arg0 = struct.unpack("<I", bytes(mem.byte(K.ESP0 + 4 + k) for k in range(4)))[0]
            pc, s.quiet, ncall, guard = start, False, 0, 0
            reg = uc.reg_read
            try:
                while True:
                    s.why = s.pc = None
                    try:
                        uc.emu_start(pc, 0xFFFFFFF0)
                    except UcError as e:
                        if e.errno in (UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_PROT):
                            s.pc, s.why = reg(U.UC_X86_REG_EIP), "stop"
                        else:
                            ev.append(("trap", mem.segment(), str(e)))
                            return
                    if s.why == "steps":
                        raise K.Stop()
                    a = s.pc
                    guard += 1
                    if guard > 3000:
                        raise K.Stop()
                    if a is None:                            # (a division by zero can end a run without an error)
                        ev.append(("trap", mem.segment(), "stopped"))
                        return
                    s.skip = None
                    if s.why == "lock":
                        if a in s.tsc:                       # the clock: the k-th reading is the same on both sides
                            s.clock()
                        else:
                            s.atomic(a)
                        pc = a + s.len[a]
                        continue
                    esp = reg(U.UC_X86_REG_ESP)
                    if a == K.RET:
                        ev.append(("ret", mem.segment(), s.state(), s.popped(esp), s.last,
                                   tuple(reg(K.REGS[r]) == s.regs0[r] for r in ("ebx", "esi", "edi", "ebp"))))
                        return
                    ret = struct.unpack("<I", mem.rd(esp, 4))[0]
                    if a in s.ext:
                        pc = s.helper(s.ext[a], esp, ret)
                        if pc is not None:
                            continue
                    c = site(ncall, a, s.last)
                    if c is None:
                        s.native, pc, s.level = ret, a, esp + 4
                        continue
                    if not s.blob and OBJ <= a < OBJ + OBJN:
                        mem.wild = True
                    # (FUNr_..: il2c_lift.reg_words: its registers are the first parameters of the C++ function)
                    nr = len(c["regs"])
                    by = nr if s.blob else 0
                    this = reg(U.UC_X86_REG_ECX) if c["this"] and not nr else None
                    words = [struct.unpack("<I", mem.rd(esp + 4 + 4 * k, 4))[0] for k in range(c["words"] + by)]
                    if nr and not by:
                        words = [reg(K.REGS[x]) if x[:3] != "xmm" else reg(XMM[int(x[3])]) >> 32 * (x[4:] == "+") & M32
                                 for x in c["regs"]] + words
                    zone = [s.wid.get(esp + 4 * k) for k in range(1 + c["words"] + by)]
                    past = {k + (nr if nr and not by else 0) for k, w in enumerate(zone[1:]) if w in s.gone}
                    s.gone.update(w for w in zone if w)       # (once passed, an argument's word is the callee's)
                    for k in range(4 + 4 * (c["words"] + by)):       # (an argument's word is read by the callee)
                        s.rid.add(s.wid.get(esp + k))
                    ptr = []
                    for j, q in enumerate([this] + words):
                        if q is not None and frame(q):
                            ptr.append((j, q, [(o, bytes(mem.w[q + o + z][0] for z in range(4)), s.wid.get(q + o))
                                               for o in range(0, WINDOW, 4) if all(q + o + z in mem.w for z in range(4))] if not s.blob else
                                        [(o, bytes(mem.w.get(q + o + z, (UNSET >> 8 * z & 255,))[0] for z in range(4)), s.wid.get(q + o))
                                         for o in range(0, WINDOW, 4) if any(q + o + z in mem.w for z in range(4))]))
                    # (`push ecx; mov byte ptr [esp], 1`: of that word the call is given what was written, the rest is ecx's)
                    part = {} if s.blob else {k + (nr if nr and not by else 0): q for k in range(c["words"]) for q in [next(
                        (z for z in range(1, 4) if s.wpc.get(s.wid.get(esp + 4 + 4 * k + z)) in s.rooms), 0)]
                        if q and s.wpc.get(s.wid.get(esp + 4 + 4 * k)) not in s.rooms}
                    ev.append(("call", a, this, words, mem.segment(), ptr, s.last, past, part))
                    if c["over"]:                             # (it throws or ends the program: nothing after it runs)
                        return
                    ncall += 1
                    if ncall > K.MAXCALL:
                        raise K.Stop()
                    mem.g += 1
                    for j, q, _w in ptr:                      # what the callee stores through a frame address
                        s.esc.append((q, (c["key"], j), len(ev)))
                        # (where the object lies in the original's frame: the C++ may have it at a better address,
                        # and what is behind it: the same words are filled)
                        odd, mine = s.odd_of.get((len(ev), j)) or (q & 3, None) if s.blob else (q & 3, set())
                        s.odd[len(ev), j] = odd, mine
                        for o in FILL.get((c["key"], j), {0}):
                            if o and (odd or any(q < p <= q + o for p, _k, _n in s.esc)) if mine is None or not s.blob else o not in mine:
                                continue                      # (another object begins before it: not this one's any more)
                            if not s.blob:
                                mine.add(o)
                            # (up to the next dword: at an odd address stands a char or a short, and its neighbour is another's)
                            for z, x in enumerate(struct.pack("<I", mem.remains(mem.g, j, o))[:4 - (odd + o & 3)]):
                                mem.w[q + o + z] = (x, mem.g)
                                s.wid.pop(q + o + z, None)
                    ra, rd, rf = mem.result(mem.g)
                    if this and a in s.makers:                # a constructor returns its object
                        ra = this
                    if c["eax"] or s.blob:                    # (a static callee can leave eax, and cl knows: zlib's putShortMSB)
                        uc.reg_write(U.UC_X86_REG_EAX, ra)
                    if c["ecx"] or s.blob:
                        uc.reg_write(U.UC_X86_REG_ECX, K.mix(seed, mem.g, 5) & M32)
                    if c["edx"] or c["wide"] or s.blob:
                        uc.reg_write(U.UC_X86_REG_EDX, rd)
                    uc.reg_write(U.UC_X86_REG_ESP, esp + 4 + c["pop"] + 4 * by * bool(c["pop"]))
                    if c.get("xret") and not s.blob:          # (xmmregs.py: a static function's float comes back in xmm0)
                        uc.reg_write(XMM[0], int.from_bytes(struct.pack("<f" if c["xret"] == 4 else "<d", rf), "little"))
                    elif c["float"]:
                        s.push(rf)
                    pc = ret
                    if pc == K.RET:
                        esp = reg(U.UC_X86_REG_ESP)
                        ev.append(("ret", mem.segment(), s.state(), s.popped(esp), s.last,
                                   tuple(reg(K.REGS[r]) == s.regs0[r] for r in ("ebx", "esi", "edi", "ebp"))))
                        return
            finally:
                s.quiet = True

        def popped(s, esp):
            """the bytes of stack arguments the return removes"""
            n = esp - s.top - 4
            return n - 4 * len(s.regs_in) if n > 0 else n

        def tiny(s, code, back=None):
            """a few instructions run on the side; back: a double left at TR+0x100"""
            q, s.quiet = s.quiet, True
            s.uc.mem_write(K.TR, code + b"\x90")
            s.uc.ctl_remove_cache(K.TR, K.TR + 0x40)           # (else it may run a translation made for another end, and on)
            s.uc.emu_start(K.TR, K.TR + len(code))
            s.quiet = q
            return struct.unpack("<d", bytes(s.uc.mem_read(K.TR + 0x100, 8)))[0]

        def push(s, x):
            s.uc.mem_write(K.TR + 0x100, struct.pack("<d", x))
            s.tiny(b"\xdd\x05" + struct.pack("<I", K.TR + 0x100))

        def pop(s):
            return s.tiny(b"\xdd\x1d" + struct.pack("<I", K.TR + 0x100))

        def helper(s, name, esp, ret):
            """cl's own helper or a library function the object names: done here. -> where to go on, None: not one"""
            uc, m = s.uc, s.m
            n = name.lstrip("_@").split("@")[0]
            arg = lambda k: struct.unpack("<I", m.rd(esp + 4 + 4 * k, 4))[0]
            dbl = lambda k: struct.unpack("<d", m.rd(esp + 4 + 8 * k, 8))[0]
            w = lambda r, v: uc.reg_write(r, v & M32)
            pop = 0

            def sg(v):
                return v - (1 << 64) if v >> 63 else v

            def fl(f, *x):
                try:
                    return f(*x)
                except (ValueError, OverflowError, ZeroDivisionError):
                    raise K.Stop()
            if n in ("chkstk", "alloca_probe", "alloca_probe_8", "alloca_probe_16"):
                e = esp + 4 - uc.reg_read(U.UC_X86_REG_EAX)
                w(U.UC_X86_REG_ESP, e & {"8": ~7, "6": ~15}.get(n[-1], ~0))
                return ret
            if n in ("ftol2", "ftol2_sse", "ftol3", "ftol", "ftol2_sse_excpt"):
                v = s.pop()
                v = int(v) if v == v and abs(v) < 2 ** 63 else -2 ** 63
                w(U.UC_X86_REG_EAX, v)
                w(U.UC_X86_REG_EDX, v >> 32)
            elif n in ("allmul", "alldiv", "aulldiv", "allrem", "aullrem"):
                a, b = arg(0) | arg(1) << 32, arg(2) | arg(3) << 32
                if n[1] == "l" and n != "allmul":
                    a, b = sg(a), sg(b)
                if n != "allmul" and not b:
                    raise K.Stop()
                q = a * b if n == "allmul" else abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
                v = a - b * q if n.endswith("rem") else q
                w(U.UC_X86_REG_EAX, v)
                w(U.UC_X86_REG_EDX, v >> 32)
                pop = 16
            elif n in ("alldvrm", "aulldvrm"):               # (the quotient in edx:eax, the rest in ebx:ecx)
                a, b = arg(0) | arg(1) << 32, arg(2) | arg(3) << 32
                if n[1] == "l":
                    a, b = sg(a), sg(b)
                if not b:
                    raise K.Stop()
                q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
                for r_, v in ((U.UC_X86_REG_EAX, q), (U.UC_X86_REG_EDX, q >> 32), (U.UC_X86_REG_ECX, a - b * q),
                              (U.UC_X86_REG_EBX, a - b * q >> 32)):
                    w(r_, v)
                pop = 16
            elif n in ("allshl", "allshr", "aullshr"):
                a, c = uc.reg_read(U.UC_X86_REG_EAX) | uc.reg_read(U.UC_X86_REG_EDX) << 32, uc.reg_read(U.UC_X86_REG_ECX) & 255
                v = a << c if n == "allshl" else (sg(a) if n == "allshr" else a) >> c
                w(U.UC_X86_REG_EAX, v)
                w(U.UC_X86_REG_EDX, v >> 32)
            elif n == "rdtsc":
                s.clock()
            elif n == "security_check_cookie":
                pass
            elif n.startswith("CI") and hasattr(math, n[2:]):
                x = [s.pop()]
                if n[2:] in ("atan2", "pow", "fmod"):
                    x.insert(0, s.pop())
                s.push(fl(getattr(math, n[2:]), *x))
            elif n.startswith("_libm_sse2_") or n.startswith("libm_sse2_"):      # (/arch:SSE2: cl's exp() and the like: xmm0 in and out)
                f = n.split("sse2_")[1].rstrip("f")
                if not hasattr(math, f):
                    return None
                v = [struct.unpack("<d", (uc.reg_read(r_) & (1 << 64) - 1).to_bytes(8, "little"))[0] for r_ in (U.UC_X86_REG_XMM0, U.UC_X86_REG_XMM1)]
                v = float(fl(getattr(math, f), *(v if f in ("atan2", "pow", "fmod") else v[:1])))
                uc.reg_write(U.UC_X86_REG_XMM0, int.from_bytes(struct.pack("<d", v), "little"))
            elif n in CDECL:
                def run(z):
                    k = 0
                    while m.rd(arg(z) + k, 1) != b"\0":
                        k += 1
                        if k > 4096:
                            raise K.Stop()
                    return k
                if n in ("memcpy", "memmove", "memset", "memcmp") and arg(2) > 0x4000:
                    raise K.Stop()
                if n in ("memcpy", "memmove"):
                    b = m.rd(arg(1), arg(2))
                    s.store(arg(0), b)
                    v = arg(0)
                elif n == "memset":
                    s.store(arg(0), bytes([arg(1) & 255]) * arg(2))
                    v = arg(0)
                elif n == "strlen":
                    v = run(0)
                elif n == "strcmp":
                    a, b = m.rd(arg(0), run(0) + 1), m.rd(arg(1), run(1) + 1)
                    v = (a > b) - (a < b)
                elif n == "memcmp":
                    a, b = m.rd(arg(0), arg(2)), m.rd(arg(1), arg(2))
                    v = (a > b) - (a < b)
                elif n == "abs":
                    v = abs(K.sx(arg(0), 4))
                elif n == "wcslen":
                    raise K.NotJudged("the library function wcslen")
                else:
                    f = getattr(math, n)
                    s.push(float(fl(f, *([dbl(0), dbl(1)] if n in ("atan2", "pow", "fmod") else [dbl(0)]))))
                    v = None
                if v is not None:
                    w(U.UC_X86_REG_EAX, v)
            else:
                return None
            w(U.UC_X86_REG_ESP, esp + 4 + pop)
            return ret

        def store(s, a, b):
            """a library function's store (no write hook sees it)"""
            if frame(a):
                s.nw += 1
                s.wid.update({a + k: s.nw for k in range(len(b))})
            s.m.wr(a, b)

    IMPORTS = {}
    try:
        pe = pefile.PE(image, fast_load=True)
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
            for i in e.imports:
                if i.name:
                    IMPORTS[i.name.decode("latin-1")] = i.address
    except Exception:
        pass
    FILL = {}

    # ---- comparing
    def near(x, y, A, B):
        """two dwords (bytes) each side stored as (half of) a floating value, and those are a rounding apart"""
        for u in A.fpvals.get(x, ()):
            for v in B.fpvals.get(y, ()):
                if len(u) == len(v):
                    for k in range(0, len(u), 4 if len(u) != 8 else 8):
                        c = "<f" if len(u) != 8 else "<d"
                        p, q = struct.unpack_from(c, u, k)[0], struct.unpack_from(c, v, k)[0]
                        if (len(u) == 8 or u[k:k + 4] == x and v[k:k + 4] == y) and (K.near(p, q) or p != p and q != q):
                            return True
        return False

    def text(side, a, n=64):
        return side.m.rd(a, n)

    def apart_of(A, B):
        """how far apart the two sides' frame objects are: an address made of one, outside the frame through a made-up index
        or a made-up strlen, is as far from the other side's"""
        at = {k: q for q, k, _n in A.esc}
        return {(q - at[k]) & M32 for q, k, _n in B.esc if k in at} - {0}

    def same(x, y, A, B, size=4):
        """one argument, returned or stored dword of the original (x) and of ours (y)"""
        m = (1 << 8 * size) - 1
        if x & m == y & m or x & m == UNSET & m:               # (the original leaves it unset: anything will do)
            return True
        if A.regs0 and all((x ^ y) >> k & 255 == 0 or (y ^ UNSET) >> k & 255 == 0 and (x ^ A.regs0["ecx"]) >> k & 255 == 0
                           for k in range(0, 8 * size, 8)):    # (`push ecx` for room, one byte set: the others are nobody's)
            return True
        if x >> 8 == UNSET >> 8 and not (x ^ y) & 255:         # (one byte set, the others the original's own leftovers)
            return True
        if size < 4:
            return False
        if frame(x) and frame(y):
            return True
        if near(x.to_bytes(4, "little"), y.to_bytes(4, "little"), A, B):
            return True
        if 16 < (y - x) & M32 < M32 - 16 and {(y - x) & M32, (x - y) & M32} & apart_of(A, B):  # (or it was taken off)
            return True
        if y in B.vtables and A.orig.base <= x < A.orig.base + A.orig.size:
            return True                                        # (a class of the unit: cl made its table; its slots are not looked at)
        if OBJ <= y < OBJ + len(B.blob):                       # our own copy of a constant: the same bytes
            b = B.data(y, 64)
            n = b.find(b"\0") + 1 or 64
            return A.orig.dword(x) is not None and text(A, x, n) == b[:n]
        return False

    def stores(a, b, A, B, where):
        (a, a0, by, loose), (b, b0, byb, _u) = a, b
        diff = sorted(t for t in set(a) | set(b) if a.get(t) != b.get(t))
        apart = apart_of(A, B) if diff else ()
        apart = {*apart, *(-d & M32 for d in apart)}           # (a frame's address added to a made-up number, or taken off it)
        for t in diff:
            if t in loose or a0.get(t) == b0.get(t):
                continue
            if any(a0.get(t) == b0.get((t + d) & M32) if t in a0 else b0[t] == a0.get((t - d) & M32) for d in apart):
                continue
            w, n = (by.get(t) or byb[t])
            w += (t - w) % (1 << 32) & ~3                      # the dword of the store the address is in
            x, y = ([c.get(w + k) for k in range(4)] for c in (a0, b0))
            if None in x and None not in y and y != x and A.fpvals:       # (a value stored over itself is no store: a rounding apart it is)
                z = [text(A, w + k, 1)[0] if q is None else q for k, q in enumerate(x)]
                if near(bytes(z), bytes(y), A, B):
                    continue
            if None not in x and None not in y and same(int.from_bytes(bytes(x), "little"), int.from_bytes(bytes(y), "little"), A, B):
                continue
            how = "the C++ does not store" if not any(q is not None for q in y) else "only the C++ stores" if not any(
                p is not None for p in x) else "another value"
            raise K.Wrong("store", "%s: %s at %x" % (where, how, t))

    PARAM = {"D": 1, "E": 1, "C": 1, "_N": 1, "F": 2, "G": 2}

    def compare(A, B, O, done):
        """the two runs' events. O: the function's facts (Facts)"""
        ea, eb = A.ev, B.ev
        if O.sret:                                             # the object it returns: its maker cannot be seen filling it
            for X in (A, B):
                late = [{}, {}, {}]
                for e in X.ev:
                    seg = next((q for q in e if isinstance(q, tuple) and len(q) == 4 and all(isinstance(z, dict) for z in q[:3])), None)
                    if seg is None:
                        continue
                    for q, z in zip(seg, late):
                        if e[0] != "call":
                            for t, v in z.items():
                                q.setdefault(t, v)
                        else:
                            z.update((t, q.pop(t)) for t in [t for t in q if (t - X.arg0) & M32 < 64])
        for k, (a, b) in enumerate(zip(ea, eb)):
            O.at = k
            if a[0] != b[0]:
                raise K.Wrong("flow", "the original reaches a %s (after %x), the C++ a %s%s" % (
                    a[0], a[6] if a[0] == "call" else a[4] if a[0] == "ret" else 0, b[0], " to %x" % b[1] if b[0] == "call" else ""))
            if a[0] == "call":
                key = a[6]
                if a[1] != b[1]:
                    raise K.Wrong("call", "at %x to %x, the C++ calls %s" % (key, a[1], B.ext.get(b[1], "%x" % b[1])))
                stores(a[4], b[4], A, B, "before the call at %x" % key)
                if a[2] is not None and not same(a[2], b[2], A, B):
                    raise K.Wrong("argument", "this of the call at %x" % key)
                sz, given = O.sizes(key, len(a[3])), O.given_to(key)
                for j, (x, y) in enumerate(zip(a[3], b[3])):
                    if j in a[7] and (j in b[7] or not y or y & (1 << 8 * sz[j]) - 1 == UNSET & (1 << 8 * sz[j]) - 1 or A.own(x) and sz[j] == 4):
                        continue                              # (what an earlier call left on the stack: `sub esp, N` for an object)
                    n = min(sz[j], a[8].get(j, 4))
                    if given is not None and given.get(str(j), 0) < n and not same(x, y, A, B, n):
                        n = given.get(str(j), 0)              # (an empty object passed by value, a byte of a pushed register:
                        if not n or same(x, y, A, B, n):      # the callee's own code never looks at the rest)
                            A.dead.add((key, j))
                            continue
                    if not same(x, y, A, B, n):
                        raise K.Wrong("argument", "argument %d of the call at %x: %x, the C++ %x" % (j, key, x, y))
                pointed(a, b, A, B, O, done)
            elif a[0] == "ret":
                stores(a[1], b[1], A, B, "before the return")
                if a[3] != b[3]:
                    raise K.Wrong("stack", "the original's ret removes %d bytes, the C++'s %d" % (a[3], b[3]))
                if not all(b[5]) and all(a[5]):
                    raise K.Wrong("stack", "a saved register is not restored")
                t = O.returns(a[4])
                if t == "f":
                    x, y = a[2][2], b[2][2]
                    if O.xret:                                # (the original's result is in xmm0, the C++'s in st0)
                        x = struct.unpack("<f" if O.xret == 4 else "<d", (a[2][3] & (1 << 8 * O.xret) - 1).to_bytes(O.xret, "little"))[0]
                    if x is not None and y is not None and abs(x) < 1e39 and not abs(y) < 1e39:
                        raise K.Wrong("range", "the float %s, the C++ %s" % (x, y))
                    if x is None or y is None or not K.near(x, y):
                        raise K.Wrong("return", "the float %s, the C++ %s" % (x, y))
                elif t:
                    if (O.bool or a[4] in O.boolret) and t == 1 and a[2][0] & 255 and b[2][0] & 255 == 1:
                        continue                              # (a bool: `return f(x)` gives the call's al on, here a made-up 5)
                    if not same(a[2][0], b[2][0], A, B, min(t, 4)) or t == 8 and not same(a[2][1], b[2][1], A, B):
                        raise K.Wrong("return", "%x, the C++ %x%s" % (a[2][0], b[2][0], " (declared void)" if O.void else ""))
            else:
                stores(a[1], b[1], A, B, "before the trap")
        O.at = min(len(ea), len(eb))
        if done and len(ea) != len(eb):
            raise K.Wrong("flow", "one side goes on")

    def pointed(a, b, A, B, O, done):
        """The words the original stored into an object of its frame, whose address this call gets, and never reads
        itself: only the callee can want them, so ours must be there too."""
        if not done or O_D[0]:
            return
        ys = {j: (q, dict((o, v) for o, v, _w in ws)) for j, q, ws in b[5]}
        A.starts |= {q for _j, q, _w in a[5]} | {p for p, _k, _at in A.esc}     # (another object starts there)
        ptrs = sorted(A.starts)
        given = O.given_to(a[6])
        for j, q, ws in a[5]:
            if j not in ys or q in A.none:
                continue
            if j and given is not None and str(j - 1) not in given:      # (only looks like an address: the callee never reads it)
                if any(ys[j][1].get(o) != v for o, v, _w in ws):
                    A.dead.add((a[6], j - 1))
                continue
            for o, v, w in ws:
                if w is None or q + o >= K.ESP0 or w in A.rid or w in A.told or any(q < p <= q + o for p in ptrs) or \
                        any(e <= q + o < e + 12 for e in A.eh) or o and not A.near_write(q, o, w):
                    continue
                if q & 3 and o:                               # (at an odd address stands a char or a short: past it, another's bytes)
                    continue
                if A.wpc.get(w) in A.espst or not A.own(A.wpc.get(w) or 0):       # (esp, or what __SEH_prolog leaves: the unwinder's)
                    continue
                if A.wpc.get(w) in O.room:                    # (`push ecx` to make room for the object: no value of it)
                    continue
                if v == struct.pack("<I", A.regs0["ecx"]) and A.eh:      # (`this`, kept for the unwind code)
                    continue
                A.told.add(w)
                y = ys[j][1].get(o)
                if y is None or not same(int.from_bytes(v, "little"), int.from_bytes(y, "little"), A, B):
                    if w in A.plain or o and K.ESP0 - q - o in O.named:      # (read again on another path, or its own address
                        #                                       is taken, `&(a < b ? a : b)`: it may be a local of its own)
                        A.weak += 1
                        continue
                    raise K.Wrong("pointee", "argument %d of the call at %x points to an object whose word +%d is %s, the C++'s %s" % (
                        j, a[6], o, v[::-1].hex(), y[::-1].hex() if y else "not set"))
    O_D = [False]
    Side.near_write = lambda s, q, o, w: all(s.wid.get(q + k) or q + k in s.m.w for k in range(0, o, 4))

    class Facts:
        """what ilexport and the IL say about the original function"""
        def __init__(s, o, name):
            s.o, s.il = o, K.IL(o)
            s.il.argty = {}
            src, defs, uses = {}, {}, collections.Counter(q.split(":")[0] for x in s.il.L for q in x["s"])
            for x in s.il.L:
                for q in x["d"]:
                    defs.setdefault(q.split(":")[0], []).append((q, x))
            def narrow(q, at=None):
                """a byte pushed as a dword: all that defines it writes one byte, or widens one for this argument alone (the
                C++ declares such a parameter as a byte: il2c_lift.byte_args)"""
                n = q.split(":")[0]
                d = defs.get(n, ())
                if n.startswith("_l") and at is not None:       # (a word of the argument area: what was last stored there)
                    d = [z for z in d if s.il.L.index(z[1]) < at][-1:]
                    if d and d[0][1]["op"] == "OPASSIGN" and d[0][1]["s"][0].startswith("t"):
                        return narrow(d[0][1]["s"][0])

                def one(t):
                    return K.TY.get(t.rsplit(":", 1)[1], ("i", 4))[:2] == ("i", 1)
                byte = [one(t) or uses[n] == 1 and x["op"] == "OPASSIGN" and one(x["s"][0]) for t, x in d]
                return any(byte) and all(b or x["op"] == "OPASSIGN" and re.match(r"(\d+):", x["s"][0]) and
                                         int(x["s"][0].split(":")[0]) < 256 for b, (t, x) in zip(byte, d))
            for n_, x in enumerate(s.il.L):
                if x["op"] == "OPARG":
                    y, z = x["s"][0].rsplit(":", 1)[1], x["d"][0].rsplit(":", 1)[1]
                    s.il.argty[x["d"][0].split(":")[0]] = y if K.TY.get(y, ("i", 4))[0] == "f" else z
                    src[x["d"][0].split(":")[0]] = ("i", 1) if narrow(x["s"][0], n_) else K.TY.get(y, ("i", 4))
            s.src, s.ins, s.cache = src, {i[0]: i for i in o["ins"]}, {}
            has = {x["a"] for x in s.il.L}
            s.room = {i[0] for i in o["ins"] if i[2] == "push" and i[0] not in has} if o["ins"] and len(o["ins"][0]) > 1 else set()
            s.lo = int(o["va"], 16)
            s.hi = s.lo + o["size"]
            s.rets = {x["a"]: x for x in s.il.L if x["op"] == "OPRET"}
            s.void = bool(re.search(r"@@(?:Y[AGI]|[A-Z][AB][EAGI])X", name))
            s.name = name
            bools = {d[:-5] for x in s.il.L for d in x["d"] if d.endswith(":b001")}
            s.boolret = {a for a, x in s.rets.items() if x["s"] and x["s"][0].split(":")[0] in bools}      # (gives on a callee's bool)
            s.xret = 0
            if o.get("xret"):
                s.xret = max([K.TY.get(x["s"][0].rsplit(":", 1)[1], ("f", 4))[1] for x in s.rets.values() if x["s"]] or [4])
            # where the words of the function's callers begin: past the arguments it names (further, when it takes their address)
            args = [(int(m[1]), "s0=&" in l) for l in o["il"] for m in re.finditer(r"\b_a(\d+):", l)]
            s.named = {int(m[1]) for l in o["il"] for m in [re.search(r" <- _l(\d+):1004 ;.*\bs0=&", l)] if m}
            s.above = K.ESP0 + (0x104 if any(z for _a, z in args) else 12 + max([z for z, _a in args] or [0]))

        def call(s, key):
            c = s.cache.get(key)
            if c is None:
                c = s.cache[key] = s.call_(key)
                if type(c) is dict:
                    m = re.match(r"\?FUN_([0-9a-f]{8})@@", c["x"]["s"][0])
                    c["regs"] = s.o.get("own_words", {}).get(str(int(m[1], 16)), ()) if m and s.own else ()
            return c

        def call_(s, key):
            lines, i = s.il.calls.get(key) if key in s.il.calls else None, s.ins.get(key)
            if not lines and i and len(i) > 4 and any(re.match(r"b[a-z]\d+$", k) and v.endswith(".%x" % i[3])
                                                      for q in s.il.calls.values() for x in q for k, v in x["n"].items()):
                # (the copy constructor of an object passed by value: the IL has it as a note of the call that gets the object)
                return dict(key=key, this=True, words=1, pop=4, over=False, eax=True, ecx=True, edx=True, float=False, wide=False, sizes=[4],
                            x=dict(a=key, op="OPCALL", d=[], s=["?FUN_%08x@@YAXXZ:1004" % i[3]], n={"thiscall": "1"}))
            if not lines:
                return "helper" if lines is not None or key in s.o.get("helpers", ()) else "none"
            x = lines[0]
            this, w = s.il.words(x)
            info = i[4] if i and len(i) > 4 else None
            pop = info[0] if info and info[0] is not None else None
            if w is None:
                if not pop:
                    raise K.NotJudged("a by-value object and the callee does not pop")
                w = pop // 4
            elif pop and pop // 4 > w:
                w = pop // 4
            t = [K.TY.get(d.rsplit(":", 1)[1], ("i", 4, 0)) for d in x["d"]]
            return dict(key=key, this=this, words=w, over=key in s.o.get("noret", ()) or key in s.o.get("throws", ()), pop=pop if pop is not None else 4 * w if this or "stdcall" in x["n"] else 0,
                        eax=not info or len(info) < 4 or info[3] or bool(x["d"]), ecx=not info or info[1], edx=not info or info[2], float=any(q[0] == "f" for q in t), wide=any(q[1] == 8 and q[0] != "f" for q in t), x=x,
                        xret=t[0][1] if "xret" in x["n"] else 0)

        def given_to(s, key):
            """{stack argument: bytes of it the callee reads} of the call at key by the callee's own code (calleefacts.py),
            None where that is not known: then every argument is compared"""
            c = s.call(key)
            m = re.match(r"\?FUN_([0-9a-f]{8})@@", c["x"]["s"][0]) if type(c) is dict and not c["regs"] else None
            return s.o.get("reads", {}).get(m[1]) if m else None

        def sizes(s, key, n):
            """how many bytes of each stack word the callee can look at"""
            c = s.call(key)
            out = c.get("sizes")
            if out is None:
                out, x = [], c["x"]
                if s.il.words(x)[1] is not None:
                    for k, t in enumerate(x["s"][1:]):
                        if k == 0 and "thiscall" in x["n"]:
                            continue
                        if "bv%d" % k in x["n"]:
                            out += [4] * ((int(x["n"]["bv%d" % k]) + 3) // 4)
                            continue
                        q = x["n"].get("bc%d" % k) or x["n"].get("bw%d" % k)
                        if q:                                 # (an object its copy constructor built there: what that call was given is
                            out += [0] * ((int(q.split(".")[0]) + 3) // 4)     # compared; the rest is what the stack held)
                            continue
                        nm, ty = t.rsplit(":", 1)
                        q = K.TY.get(s.il.argty.get(nm, ty), ("i", 4))
                        z = min(q[1], s.src.get(nm, ("i", 4))[1]) if q[0] == "i" else q[1]
                        out += [min(z, 4)] * max(1, q[1] // 4)
                out = c["sizes"] = (out + [4] * n)[:max(n, len(out))]
            return out

        def returns(s, last):
            """'f', the size of the integer the original returns, or None"""
            x = s.rets.get(last) or (next(iter(s.rets.values())) if len(s.rets) == 1 else None)
            if x is None:
                q = [y for y in s.rets.values() if y["s"]]
                x = q[0] if len(q) == len(s.rets) and q else None
            if x is None or not x["s"]:
                return None
            t = K.TY.get(x["s"][0].rsplit(":", 1)[1], ("i", 4, 0))
            q = x["s"][0].split(":")[0]                          # (`mov al, 0` on one path, a call's result on another: a byte)
            if any(d.split(":")[0] == q and K.TY.get(d.rsplit(":", 1)[1], ("i", 4))[:2] == ("i", 1) for y in s.il.L for d in y["d"]):
                t = ("i", 1)
            m = re.search(r"@@(?:Y[AGI]|[A-Z][AB][EAGI])(_N|[DECFG])", s.name)
            z = PARAM[m.group(1)] if m else 4
            # (a byte returned elsewhere: a bool or char function, whose `mov al, 1` leaves the rest of eax as it was)
            z = min([z] + [K.TY.get(y["s"][0].rsplit(":", 1)[1], ("i", 4, 0))[1] for y in s.rets.values() if y["s"]] or [4])
            return "f" if t[0] == "f" else None if t[0] == "v" else min(t[1], z) if t[1] <= 4 else 8

    class Duo:
        def __init__(s, image_):
            s.img = K.Img()
            s.fresh()

        def fresh(s):
            s.A, s.B, s.n = Side(s.img), Side(s.img), 0
            s.B.uc.mem_map(OBJ, OBJN)

        def one(s, o, cpp, runs=1200, secs=12.0, only=None):
            """-> the verdict for one version (a dict). only: one state, (seed, ov) as a wrong verdict gives it"""
            s.n += 1
            if s.n % 200 == 0:
                s.fresh()
            A, B = s.A, s.B
            obj = Object(cpp["obj"])
            B.load(obj)
            va = int(o["va"], 16)
            start = [n for n in B.syms if re.search("FUNr?_" + o["va"], n) and not n.startswith(("__ehhandler", "__unwind", "__catch", "__tryend", "$"))
                     and obj_code(obj, n)]
            thunk = open(cpp["obj"], "rb").read().split(b"lbench-thunk ", 1)[1:]
            if thunk:
                pre = thunk[0].split(b"\0", 1)[0].decode("latin-1").strip()
                start = [n for n in B.syms if n.startswith(pre)] or start
            if not start:
                return dict(verdict="not judged", nj={"no function of its name": 1})
            start = min(start, key=len)
            O = Facts(o, start)
            A.regs_in, B.regs_in = (), tuple(o.get("own_words", {}).get(str(va), ())) if "FUNr_" + o["va"] in start else ()
            A.rooms, B.rooms = O.room, set()
            A.given = B.given = tuple(o.get("own_words", {}).get(str(va), ()))
            O_D[0] = o["od"]
            with open(cpp["src"], errors="replace") as f:
                text = f.read()
            O.own = "FUNr_" in text
            O.bool = bool(re.search(r"(?m)^(?:extern \"C\" )?bool (?:__\w+ )?FUNr?_%s\(" % o["va"], text))
            if re.search(r"(?m)^(?:__declspec\(noinline\) )?static (?!__forceinline)(?:__declspec\(noinline\) )?[^\n;=]*\bFUN_[0-9a-f]{8}\(", text):
                return dict(verdict="not judged", nj={"a static function: cl chooses the registers it is given values in": 1})
            O.sret = bool(re.search(r"(?m)^il2c_R [^;{}]*\bFUN_%s\(" % o["va"], text))
            # what the constructor of a stand-in class made with `new` is one call of: T's own constructor
            A.makers = B.makers = {int(q, 16) for q in re.findall(
                r"__forceinline N\d+_[0-9a-f]{8}\([^)]*\) \{\s+\(\(C_\w+\*\)\(+int\)this\)+->FUN_([0-9a-f]{8})\([^;]*\);\s+\}", text)}
            FILL.clear()
            A.starts = {K.ESP0 + x for x in o.get("objs", ())}     # (what the unwind code destroys: objects of their own)
            A.kind, A.fsw, A.len, A.cmps, A.edges = {}, {}, {}, {}, set()
            A.tsc, B.tsc, A.live, A.weak, A.dead = set(), set(), set(o.get("live", ())), 0, set()
            B.fsw, B.len = {}, {}
            targets = {i[3] for i in o["ins"] if len(i) > 4}
            stubs = {a for a, n in B.names_at.items() if (B.known(n) in targets or n == start) and obj_code(obj, n)}
            want = {a: B.known(n) for a, n in B.names_at.items() if a in stubs}
            again = {i[0] for i in o["ins"] if len(i) > 4 and i[3] == O.lo}         # its calls of itself: calls like any other
            ownA = lambda a: O.lo <= a < O.hi and not (a == O.lo and A.last in again)
            # a library function the C++ calls by its name (memcpy): the original's own code of it runs
            # (an import: the same function done here, as the C++'s call of it is)
            back = {a: n for n, a in IMPORTS.items()}
            A.ext = {}
            for t in targets:
                o_ = t - s.img.base
                if 0 <= o_ < s.img.size - 6 and s.img.mem[o_] == 0xFF and s.img.mem[o_ + 1] == 0x25:
                    n = back.get(struct.unpack_from("<I", s.img.mem, o_ + 2)[0])
                    if n and (n in CDECL or n.startswith("_CI") and hasattr(math, n[3:])) and any(
                            q.lstrip("_") == n.lstrip("_") for q in B.ext.values()):
                        A.ext[t] = n
                        if t in B.names.values():             # (the project's names have it: the C++'s call goes to the same place)
                            B.ext[t] = n
            named = targets - set(B.names.values()) - set(want.values()) if any(n.lstrip("_") in CDECL for n in B.ext.values()) else set()
            t0, cov, res = time.time(), set(), collections.Counter()
            calls, wrong, nj, soft = [], [], collections.Counter(), collections.Counter()

            def siteA(k, a, last):
                c = O.call(last)
                if a in named and s.img.mem[a - s.img.base] != 0xFF:
                    c = "helper"
                if c == "helper":
                    if not (s.img.base <= a < s.img.base + s.img.size) or s.img.mem[a - s.img.base] == 0xFF:
                        raise K.NotJudged("a runtime helper")
                    return None
                if c == "none":
                    raise K.NotJudged("the IL has no call at %x" % (last or 0))
                calls.append(c)
                return c

            def siteB(k, a, last):
                if k >= len(calls):
                    raise K.Wrong("call", "the C++ calls %s, the original calls nothing more" % B.ext.get(a, "%x" % a)) if doneA[0] else K.Stop()
                if a in B.ext and B.ext[a].startswith("__CxxThrowException") and A.ev[k][6] in o.get("throws", ()):
                    want[a] = A.ev[k][1]                       # (`throw x`: the description of its type is one of cl's making)
                    calls[k]["sizes"] = [4, 0]
                elif a in B.ext and B.ext[a].startswith("??"):  # (which function it stands for: the same one each time)
                    want.setdefault(a, A.ev[k][1])
                elif a in B.ext and A.ev[k][1] != a:
                    raise K.NotJudged("the outside symbol " + B.ext[a])
                return calls[k]
            ownB = lambda a: OBJ <= a < OBJ + 0x200000 and (a not in stubs or B.last is None)
            rng = __import__("random").Random(va)
            pool = [0, 1, M32, 2, 3, 4, 0x3F800000, 0xBF800000, 0x3F000000, 0x80000000, 0x7FFFFFFF, 0x30001000]
            for i in md.disasm(bytes(s.img.mem[va - s.img.base:va - s.img.base + o["size"]]), va):
                for w in re.findall(r"(?:^|, )(-?(?:0x)?[0-9a-f]+)$", i.op_str) if i.mnemonic[0] != "j" and i.mnemonic != "call" else ():
                    c = int(w, 0) & M32
                    pool += [c, (c + 1) & M32, (c - 1) & M32, c * 0x1010101 & M32 if c < 256 else c]
            pool = [c for c in pool if not O.lo <= c < O.hi]        # (`mov eax, 0x8413c0; ret`, where a catch goes on: no value to call)
            doneA = [False]
            floats = any(i[2][0] == "f" or "ss" in i[2][-3:] or "sd" in i[2][-3:] or "ps" in i[2] for i in o["ins"])

            def run(X, *a):
                try:
                    X.go(*a)
                    return True
                except K.Stop:
                    return False

            def pair(seed, ov):
                """both sides from one state -> None (agree) or the difference"""
                bad = []
                for attempt in range(6):
                    calls.clear()
                    mA, mB = Mem(s.img, seed, ov, A), Mem(s.img, seed, ov, B)
                    mA.orig = True
                    A.above = O.above
                    doneA[0] = False
                    A.told = set()
                    doneA[0] = run(A, O.lo, O.hi, seed, mA, ownA, siteA)
                    B.odd_of = A.odd
                    err, dB, O.at = None, False, 1 << 30
                    try:
                        dB = run(B, B.syms[start], None, seed, mB, ownB, siteB)
                    except K.Wrong as e:
                        err = e
                    for e in range(len(B.ev)):
                        if B.ev[e][0] == "call" and B.ev[e][1] in want:
                            B.ev[e] = B.ev[e][:1] + (want[B.ev[e][1]],) + B.ev[e][2:]
                    try:
                        compare(A, B, O, doneA[0] and dB)
                        if err:
                            raise err
                        bad.append(None)
                    except K.Wrong as e:
                        e.at = O.at, str(e).split(":")[0]
                        e.wild = any(m.wild_at is not None and m.wild_at <= O.at for m in (mA, mB))
                        e.null = mA.null_at is not None and mA.null_at <= O.at
                        bad.append(e)
                    # a word of a frame object read after a call got the object's address, and nothing here wrote it: the
                    # callee does. Both sides again with that (one of them may have found an old value there)
                    more = {}
                    for X in (A,):                             # (a field only the C++ looks for is no field: two variables side by side)
                        for q, n, set_ in X.unread:
                            c = [(p, k, at) for p, k, at in X.esc if p <= q < p + WINDOW and at <= n]
                            if c and (not max(z[0] for z in c) & 3 or q <= max(z[0] for z in c) | 3):
                                p, k, at = max(c, key=lambda z: (z[0], z[2]))
                                if (q & ~3) - 8 > p and all(set_.get((q & ~3) - r, -1) >= at for r in (4, 8)):
                                    continue                  # (the two fields below it are set here after the call: a vector
                                    #                           whose last nobody sets, near what the callee fills)
                                if (q - p) & ~3 not in FILL.get(k, {0}):
                                    more.setdefault(k, {0}).add((q - p) & ~3)
                    if not more:
                        break
                    for k, v in more.items():
                        FILL.setdefault(k, {0}).update(v)
                if bad[-1] and (bad[-1].kind == "range" or A.inf != B.inf):    # (x87's extended range against a float's, where one side
                    # rounds a value to memory and the other keeps it: not a made-up state's concern)
                    res["rounding"] += 1
                    return None
                # is the state one where the last bit decides (the sine of 1e10)? The original beside itself, its float
                # instructions rounding to single precision, upwards, and both, up and down
                # Or one where the place of the frame decides (a pointer into it, which a callee is taken to have left in an
                # object, against a made-up number)? The original again, its frame elsewhere
                for A.coarse, A.moved in ([(k, 0) for k in (1, 2, 3, 4)] if floats else []) + [(0, 0x40), (0, -0x1C0)] if bad[-1] else ():
                    A.told = set()
                    at0, A.starts = A.starts, {x + A.moved for x in A.starts}
                    K.ESP0, A.above, how = K.ESP0 + A.moved, O.above + A.moved, "rounding" if A.coarse else "place"
                    ev, vals, ours = A.ev, A.fpvals, (B.ev, B.fpvals)
                    calls.clear()
                    try:
                        try:
                            again = run(A, O.lo, O.hi, seed, Mem(s.img, seed, ov, A), ownA, siteA)
                        finally:
                            K.ESP0, A.moved, A.above, A.starts = K.ESP0 - A.moved, 0, O.above, at0
                        B.ev, B.fpvals, A.ev, A.fpvals = A.ev, A.fpvals, ev, vals
                        compare(A, B, O, again and doneA[0])
                    except K.Wrong as e:                       # (where the C++ differs or before it: no later place explains that)
                        if O.at < bad[-1].at[0] or O.at == bad[-1].at[0] and (
                                bad[-1].kind != "argument" or str(e).split(":")[0] == bad[-1].at[1]):
                            res[how] += 1
                            return None
                    finally:
                        A.coarse, A.ev, A.fpvals, (B.ev, B.fpvals) = 0, ev, vals, ours
                if bad[-1] is None or None not in bad:
                    return bad[-1]
                soft[bad[-1].kind] += 1                        # (only what the callee is taken to store makes the difference)
                return None

            n, good, after = 0, 0, None
            kept, seen, astray = [], set(), set()
            if only:
                runs = 1
            while n < runs and time.time() - t0 < secs and len(wrong) < 3:
                n += 1
                if only:
                    state = (only[0], {tuple(k): v for k, v in only[1]})
                elif n <= 12 or not kept or rng.random() < 0.1:
                    state = (n, {})
                else:                                         # a state that reached something new, with a few words chosen
                    seed, ov, asked, pairs = rng.choice(kept[-12:] if rng.random() < 0.6 else kept)
                    ov = dict(ov)
                    if pairs and rng.random() < 0.7:          # the two sides of a compare made equal, or one apart
                        x, y, z = rng.choice(pairs)
                        if rng.random() < 0.5:
                            x, y = y, x
                        m = (1 << 8 * z) - 1
                        hit = [(q, k) for q, v in asked for k in range(0, 4, z) if v >> 8 * k & m == x]
                        if hit:
                            q, k = rng.choice(hit)
                            v = dict(asked)[q]
                            y = (y + rng.choice((0, 0, 1, -1))) & m
                            v = v & ~(m << 8 * k) & M32 | y << 8 * k
                            if not frame(v) and not OBJ <= v < OBJ + OBJN and not O.lo <= v < O.hi:
                                ov[q] = v
                    else:
                        for _ in range(rng.choice((1, 1, 2, 4))):
                            if asked:
                                ov[rng.choice(asked)[0]] = rng.choice(pool)
                    state = (seed, ov)
                    if n > 24:                                # (the original alone says whether it is worth the pair)
                        calls.clear()
                        m = Mem(s.img, seed, ov, A)
                        try:
                            run(A, O.lo, O.hi, seed, m, ownA, siteA)
                        except K.NotJudged:
                            continue
                        if not A.edges - (cov | astray if m.wild else cov) and rng.random() > 0.05:
                            continue
                try:
                    bad = pair(*state)
                except K.NotJudged as e:
                    nj[re.sub(r"[0-9a-f]{6,8}", "X", str(e))] += 1
                    continue
                seen |= A.seen
                if A.edges - (cov | astray if A.m.wild else cov):
                    if A.m.wild:                               # (a branch only seen after a stray pointer: still wanted)
                        astray |= A.edges
                    else:
                        cov |= A.edges
                    kept.append((state[0], state[1], list(dict.fromkeys(A.m.asked))[:400], list(dict.fromkeys(A.pairs))[:200]))
                if bad is None:
                    good += 1
                elif bad.wild:
                    res["wild"] += 1
                elif bad.null and not only:
                    res["null"] += 1
                    after = after or dict(kind=bad.kind, msg=bad.msg, seed=state[0], ov=[[list(k), v] for k, v in state[1].items()])
                else:
                    wrong.append((bad.kind, bad.msg, state[0], [[list(k), v] for k, v in state[1].items()]))
            for w in list(wrong) if not only else ():                   # (with all the runs have shown of the objects)
                try:
                    if pair(w[2], {tuple(k): v for k, v in w[3]}) is None:
                        wrong.remove(w)
                        good += 1
                except K.NotJudged:
                    pass
            r = dict(runs=good, bad=len(wrong), tried=n, ins_run=len(seen & set(O.ins)), nins=len(o["ins"]), secs=round(time.time() - t0, 1))
            if nj:
                r["nj"] = dict(nj)
            if A.weak:
                soft["member"] = A.weak
            if soft:
                r["soft"] = dict(soft)
            r.update({k: res[k] for k in ("wild", "rounding", "place", "null") if res[k]})
            if A.dead:                                        # (arguments that differ and no code of the callee reads)
                r["unread"] = len(A.dead)
            if wrong:
                r.update(verdict="wrong", kind=wrong[0][0], msg=wrong[0][1], seed=wrong[0][2], ov=wrong[0][3], kinds=[w[0] for w in wrong])
            elif after:
                r.update(after, verdict="wrong after null")
            elif good and good >= sum(nj.values()):
                r["verdict"] = "agrees"
            elif good:
                r["verdict"] = "agrees in part"
            else:
                r["verdict"] = "not judged"
            return r

    def obj_code(obj, n):
        return any(n == q and obj.sections[si]["code"] for si, _o, q in obj.starts)

    return Duo


_D = {}


def flags_alone(flags):
    """the flags without what names files of the project: the lifted C++ includes nothing of it"""
    return " ".join(w for w in re.sub(r"(?:^|(?<= ))[/-](?:I|FI) ?\S+", "", flags).split() if w[0] in "/-")


def _judge(l):
    o = json.loads(l)
    r = {k: o.get(k) for k in ("va", "size", "status", "c2")}
    if "piece" in o:
        return dict(r, verdict="a piece", msg=o["piece"])
    if "il" not in o or not o.get("cpp"):
        return dict(r, verdict="refused" if "refused" in o else "error", msg=o.get("refused") or o.get("error"))
    if "duo" not in _D:
        _D["duo"] = _side(_D["image"])(None)
    out = []
    for c in o["cpp"]:
        if "err" in c:
            x = dict(verdict="cl error", msg=c["err"])
        else:
            try:
                x = _D["duo"].one(o, c, _D["runs"])
                if x["verdict"] != "agrees":                    # once more in new machines (a run can leave an old one broken)
                    _D["duo"].fresh()
                    x = _D["duo"].one(o, c, _D["runs"])
            except Exception:
                import traceback
                x = dict(verdict="not judged", nj={"crash " + traceback.format_exc()[-400:]: 1})
                _D["duo"].fresh()
        if o.get("mods") and "obj" in c:
            import stubregs
            from coff import Object
            q = stubregs.lost(Object(c["obj"]), o["mods"], o["va"])
            x = dict(x, stub=q) if q else x
        out.append(dict(x, name=c["name"], form=c.get("form"), src=c["src"]))
    if o.get("form_why"):
        r["form_why"] = o["form_why"]
    return dict(r, **dict(out[0], versions=out[1:]))


def _judge_init(image, runs):
    _D.update(image=image, runs=runs)


def judge(units, image, out, jobs, runs):
    """(needs unicorn) units.jsonl -> one verdict a line"""
    from concurrent.futures import ProcessPoolExecutor
    c = collections.Counter()
    with open(out, "w") as f, ProcessPoolExecutor(jobs, initializer=_judge_init, initargs=(image, runs)) as ex:
        for r in ex.map(_judge, open(units).read().splitlines(), chunksize=2):
            f.write(json.dumps(r) + "\n")
            f.flush()
            c[r["verdict"]] += 1
    print(dict(c))


def run(corp, vas, d, jobs=3, n=1, runs=1200, texts=None, forms=None, seconds=60):
    """lift, compile and judge -> the verdicts. forms None: the form runnable gives first, and the other one for the
    functions where that one does not agree (the row is the one that agrees, `versions` has the other)"""
    if forms is None and n == 1 and not texts:
        out = run(corp, vas, d, jobs, n, runs, forms="first", seconds=seconds)
        left = [r["va"] for r in out if r.get("form") and r["verdict"] != "agrees"]
        two = {r["va"]: r for r in (run(corp, left, os.path.join(d, "second"), jobs, n, runs, forms="second", seconds=seconds) if left else [])}
        for r in out:
            x = two.get(r["va"])
            if x and x.get("form") and x["form"] != r["form"]:
                keys = [k for k in list(r) + list(x) if k not in ("va", "size", "status", "c2", "form_why", "versions")]
                a, b = [{k: y[k] for k in keys if k in y} for y in (r, x)]
                a, b = (b, a) if x["verdict"] == "agrees" else (a, b)
                for k in keys:
                    r.pop(k, None)
                r.update(a, versions=[b])
        with open(os.path.join(d, "out.jsonl"), "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in out)
        return out
    import subprocess
    import liftforms
    py = liftforms.check_python()
    if not py:
        sys.exit("liftrun: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    image = json.loads(open(corp).readline())["image"]
    units, out = make(corp, vas, d, jobs, n, seconds, texts=texts, forms=forms), os.path.join(d, "out.jsonl")
    subprocess.run([py, os.path.abspath(__file__), "_judge", units, image, out, str(jobs), str(runs)], check=True, stdout=subprocess.DEVNULL)
    return [json.loads(l) for l in open(out)]


def batches(corp, vas, d, size, *a):
    """run() on `size` functions at a time; each batch's verdicts go to the end of d/all.jsonl, and what is there already is not
    done again: a run of a whole program that stops half-way loses one batch"""
    import shutil
    os.makedirs(d, exist_ok=True)
    keep = os.path.join(d, "all.jsonl")
    done = {json.loads(l)["va"]: json.loads(l) for l in open(keep)} if os.path.exists(keep) else {}
    left = [v for v in vas if v not in done]
    for k in range(0, len(left), size):
        b = os.path.join(d, "batch")
        shutil.rmtree(b, ignore_errors=True)
        rs = run(corp, left[k:k + size], b, *a)
        with open(keep, "a") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rs))
        done.update({r["va"]: r for r in rs})
        print("%s %d of %d: %s" % (time.strftime("%H:%M"), len(done), len(vas), dict(collections.Counter(r["verdict"] for r in done.values()).most_common())), flush=True)
    return [done[v] for v in vas if v in done]


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus")
    ap.add_argument("--va", default="")
    ap.add_argument("--vas", help="a file of VAs")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--versions", type=int, default=1, help="judge up to N of the lifter's versions, not only the first")
    ap.add_argument("--runs", type=int, default=1200, help="at most this many states a function")
    ap.add_argument("--seconds", type=int, default=60, help="CPU seconds a function's lifting may take (more for the biggest)")
    ap.add_argument("--batch", type=int, help="this many functions at a time, the verdicts kept in OUT/all.jsonl; started again, it goes on")
    ap.add_argument("--form", choices=("source", "general", "both"), help="which C++ (il2c_lift.runnable): the source's own shape, the IL "
                    "written down as it is, or both, each judged (default: the one runnable gives, and the other where the first does not agree; the row is the one that agrees)")
    ap.add_argument("--texts", help='{"VA": "C++"}: these texts in place of the lifter\'s')
    a = ap.parse_args()
    vas = ["%08x" % int(v, 16) for v in a.va.replace(",", " ").split() + (open(a.vas).read().split() if a.vas else [])]
    texts = json.load(open(a.texts)) if a.texts else None
    c = collections.Counter()
    go = (lambda *x: batches(*x[:3], a.batch, *x[3:])) if a.batch else run
    for r in go(a.corpus, vas or sorted(texts or ()), a.out, a.jobs, a.versions, a.runs, texts, a.form, a.seconds):
        c[r["verdict"]] += 1
        print("%s %6d bytes  %-14s %s" % (r["va"], r["size"], r["verdict"], (
            "%s: %s (seed %d)" % (r["kind"], r["msg"], r["seed"])) if r["verdict"] == "wrong" else r.get("msg") or (
            "%d runs, %d of %d instructions%s" % (r["runs"], r["ins_run"], r["nins"], "".join(
                ", %d %s" % (r[k], k) for k in ("rounding", "place", "wild", "null", "unread") if r.get(k))) if "runs" in r else "")))
        for x in r.get("versions", ()):
            print("    %-22s %s %s" % (x["name"], x["verdict"], x.get("msg", "")))
    print(", ".join("%d %s" % (n, k) for k, n in c.most_common()))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "_make":
        _make_build(a[1])
    elif a and a[0] == "_judge":
        judge(a[1], a[2], a[3], int(a[4]), int(a[5]))
    elif a and a[0] == "make":                       # CORPUS VAS-FILE DIR JOBS [VERSIONS] [TEXTS.json]: without the judging
        make(a[1], open(a[2]).read().split(), a[3], int(a[4]), int(a[5]) if len(a) > 5 else 1, texts=json.load(open(a[6])) if len(a) > 6 else None)
    else:
        main()
