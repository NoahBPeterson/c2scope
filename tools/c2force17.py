#!/usr/bin/env python3
"""c2force on cl 17.00 (Visual C++ 2012), both compilers (--c2 17.00: x64 code, --c2 17.00-x86: x86 code): given
directives of every kind, in one forced compile (docs/c2/c2force.md "cl 17.00"). c2force.py sends a run here when the
compiler is the x86 one or a line is of a kind its x64 driver (registers, slots, colours, inlining) does not have.

usage: c2force.py --c2 17.00|17.00-x86 SRC --func F [--force KIND:ARGS ...] [--line "KIND FUNC ..."] [--directives FILE]
                  [--asm-vs ORIG.txt] [--run DRIVER.c[pp]] [--write-directives FILE] [--keep DIR] [--json FILE] [-- <cl args>]
  --force reg:VAR=REG slot:VAR=OFF corder:A<B cwidth:VAR=N csplit:VAR cjoin:A=B prio:VAR=first|last|N spill:VAR
          unspill:VAR fpreg:VAR=st|mem swap:K order:R:L1<L2 hold:R:L1<L2 tailmerge|codemotion|blockmove|headmerge|
          ftail|crossjump|copyprop|cse:SITE=on|off inline:CALLEE[#k]=yes|no sswap:A=B conv:CALLEE=dead=K[,K]|sse|align|params
          recalc:VAR=on|off (a region rebuilt at its uses or kept in its register; VAR may be a constant, k0, k0x54d)
          recalcload:VAR[#k|@POS]=on|off (a spilled value's load rebuilt from its definition, or loaded; x86)
          what a profile decides: layout:ORDER speed:on|off counts:'KEY=N ... [fill]' (x86: speed:on,ncolor=off,
          size or speed for the register allocator NColor alone, with or without the on|off); what the whole link decides (x86):
          frame:align=on|off|pad|pad+callee|pad-callee; where the prolog saves callee-saved registers (x86): shrinkwrap:off|on,
          shrinkwrap:REG=entry; lists only: blocks: flowlog: inlinelog: countslog: ncolsteps: (read by ncolsteps.py) ncollog: (NColor's regions: name,
          constant, register, benefit, cost) names: (every frame element and register candidate of the build the
          other lines give, in a fixed form: `frame NAME OFFSET SIZE @INDEX`, `cand NAME WEB FIRST LAST REG|spilled #K`)
          numbers: (what lines name by number, in the same build: `block N LINE INSTRS END TARGET`, `counter OWNER COPY
          KIND KEY IDS TAKEN FALLS`, `region R NODES FIRST LAST ISSUE-ORDER`, `site KIND SITE VISITS`)
  --line  a line of the C2FORCE file as it is ('.' for FUNC: the function)"""
import argparse
import atexit
import collections
import difflib
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace  # noqa: E402
import msvc  # noqa: E402

ONE = ("csplit", "spill", "unspill", "swap")                              # KIND:ARG -> KIND FUNC ARG
TWO = ("reg", "slot", "cwidth", "cjoin", "prio", "fpreg", "inline", "tailmerge", "codemotion", "blockmove", "headmerge",
       "ftail", "crossjump", "copyprop", "cse", "frame", "recalc", "recalcload")   # KIND:A=B -> KIND FUNC A B
LISTS = ("blocks", "flowlog", "inlinelog", "countslog", "countsmap", "ncollog", "ncolsteps", "names", "numbers")   # nothing forced
PROFILE = ("layout", "speed", "counts")
KINDS = ONE + TWO + LISTS + PROFILE + ("scratch", "corder", "order", "hold", "conv", "sswap", "shrinkwrap")
X64_DRIVER = {"reg", "slot", "corder", "cwidth", "inline", "inlinelog"}   # c2force.main64's own kinds


RESULT = {}     # the run's record for --json (c2force.main writes it)


def wanted(argv, arch):
    """Whether this run is for this driver: the x86 compiler, or a line kind the x64 driver does not have."""
    if arch != "x64":
        return True
    import c2force
    tool, _ = c2trace.split_cl(argv)
    kinds = set()
    for k, x in enumerate(tool):
        v = tool[k + 1] if k + 1 < len(tool) else ""
        if x == "--line":
            return True
        if x == "--force" or x.startswith("--force="):
            kinds.add((v if x == "--force" else x[8:]).split(":")[0])
        if x == "--directives" and os.path.exists(v):
            kinds |= {ln.split()[0] for ln in c2force.file_lines(v) if ln.split()}
    return bool(kinds - X64_DRIVER)


def line_of(text, f):
    """--force KIND:ARGS -> the C2FORCE line for function f."""
    kind, _, arg = text.partition(":")
    if kind == "scratch":
        sys.exit("c2force: cl 17.00 has no scratch registers: its temporaries are allocated like variables, so force "
                 "reg:tN=REG (--force 'reg:*=REG' lists every name)")
    if kind in LISTS and not arg:
        return "%s %s" % (kind, f)
    if kind == "shrinkwrap" and arg:                   # shrinkwrap:off|on, shrinkwrap:REG=entry
        a, eq, b = arg.partition("=")
        return "shrinkwrap %s %s" % (f, "%s %s" % (a, b) if eq else arg)
    if kind == "speed":                                # speed:on|off, speed:[on|off,]ncolor=on|off
        arg = arg.replace(",", " ")
    if kind in PROFILE + ONE and arg:
        return "%s %s %s" % (kind, f, arg)
    if kind in TWO:
        a, eq, b = arg.rpartition("=")
        if eq and a and b:
            return "%s %s %s %s" % (kind, f, a, b)
    if kind == "conv" and "=" in arg:                  # conv:CALLEE=dead=K[,K..] | =sse | =align | =params (every call to it)
        return "conv %s %s" % tuple(arg.split("=", 1))
    if kind == "sswap" and "=" in arg:
        return "sswap %s %s %s" % ((f,) + tuple(arg.split("=", 1)))
    if kind == "corder" and "<" in arg:
        return "corder %s %s" % (f, " < ".join(x.strip() for x in arg.split("<")))
    if kind in ("order", "hold"):
        m = re.fullmatch(r"(\d+):(\d+(?:<\d+)+)", arg)
        if m:
            return "%s %s %s %s" % (kind, f, m.group(1), " < ".join(m.group(2).split("<")))
    sys.exit("c2force: --force %r: want one of\n%s" % (text, __doc__.split("--force ", 1)[1]))


def functions(obj):
    """{name: [(offset, text)]} of a COFF object, operands at relocations replaced by the symbol. A function's cold
    pieces (the .text$zy sections its code jumps to: what `counts` and `layout` move out of line) follow its own
    bytes, at offsets after them; jump tables are read as data (sweep)."""
    import capstone
    import pefile  # noqa: F401  (the environment check: the tools' own dependency)
    import struct
    b = open(obj, "rb").read()
    mach, nsec, _, st, ns, oh = struct.unpack_from("<HHIIIH", b, 0)
    strs = st + 18 * ns

    def text(o):
        if b[o:o + 4] == b"\0\0\0\0":
            p = strs + struct.unpack_from("<I", b, o + 4)[0]
            return b[p:b.index(b"\0", p)].decode("latin-1")
        return b[o:o + 8].rstrip(b"\0").decode("latin-1")
    syms, i = {}, 0
    while i < ns:
        o = st + 18 * i
        v, sec, ty, cl, aux = struct.unpack_from("<IhHBB", b, o + 8)
        syms[i] = (text(o), v, sec, ty, cl)
        i += 1 + aux

    def section(sec):
        """(name, raw bytes, {offset: symbol}, {offset: the table entry's target in sec, None outside it})"""
        h = 20 + oh + 40 * (sec - 1)
        size, ptr, rp = struct.unpack_from("<III", b, h + 16)
        nr, = struct.unpack_from("<H", b, h + 32)
        rel, relto = {}, {}
        for k in range(nr):
            a, s, t = struct.unpack_from("<IIH", b, rp + 10 * k)
            rel[a] = syms[s][0]
            if t in ((3,) if mach == 0x8664 else (6,)):   # ADDR32NB / DIR32: the target's offset in this section
                relto[a] = syms[s][1] + struct.unpack_from("<i", b, ptr + a)[0] if syms[s][2] == sec else None
        return b[h:h + 8].rstrip(b"\0").decode("latin-1"), b[ptr:ptr + size], rel, relto
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if mach == 0x8664 else capstone.CS_MODE_32)
    out = {}
    for name, val, sec, ty, _cl in syms.values():
        if sec <= 0 or ty != 0x20:
            continue
        _n, raw, rel, relto = section(sec)
        end = min([x[1] for x in syms.values() if x[2] == sec and x[3] == 0x20 and x[1] > val] or [len(raw)])
        rows = sweep(md, raw[val:end], val, rel, relto)
        h = 20 + oh + 40 * (sec - 1)
        rp, = struct.unpack_from("<I", b, h + 24)
        nr, = struct.unpack_from("<H", b, h + 32)
        cold = []
        for k in range(nr):                             # the cold pieces its code reaches, in section order
            a, s, _t = struct.unpack_from("<IIH", b, rp + 10 * k)
            c = syms[s][2] if s in syms else 0
            if val <= a < end and 0 < c != sec and c not in cold and section(c)[0] == ".text$zy":
                cold.append(c)
        base = end - val
        for c in sorted(cold):
            _n, raw2, rel2, relto2 = section(c)
            rows += [(base + o, t) for o, t in sweep(md, raw2, 0, rel2, relto2)]
            base += len(raw2)
        out[name] = rows
    return out


def sweep(md, code, val, rel, relto, org=0):
    """[(offset, text)] of one function's bytes, its jump tables read as data: a linear decode would run on through a
    table (and capstone stops at the first byte it cannot decode), so the code after one (the cold piece `counts` or
    `layout` puts there) would be lost or misread. An instruction never starts on a relocation: a DIR32 (x86) or
    ADDR32NB (x64) relocation where an instruction would start is a table entry, written `dd 0xTARGET` (`dd SYMBOL`
    for a case in another section: a cold piece); a byte index table (an operand's address in the function that no branch reaches) is one
    `db` row; the decode resumes at the next branch or table target after the data. Instructions are decoded at
    org + offset (an image's VA; 0 in an object), rel and relto keyed by val + offset."""
    n, off, rows, targets, datas = len(code), 0, [], set(), set()
    while off < n:
        if off + val in relto or off in datas:          # table data: entries, then up to the next code target
            while off + val in relto and off + 4 <= n:
                tg = relto[off + val]
                if tg is not None:
                    targets.add(tg - val)
                rows.append((off, "dd 0x%x" % (tg - val) if tg is not None else "dd " + rel[off + val]))
                off += 4
            if off in datas or off not in targets:
                nxt = min([t for t in targets if t > off and t < n] or [n])
                nxt = min([nxt] + [a - val for a in relto if off < a - val < nxt])
                if nxt > off:
                    rows.append((off, "db " + code[off:nxt].hex()))
                off = nxt
            continue
        ins = next(md.disasm(code[off:off + 16], org + off), None)
        if ins is None:
            rows.append((off, "db " + code[off:off + 1].hex()))
            off += 1
            continue
        here = [a for a in rel if off <= a - val < off + ins.size]
        txt = ("%s %s" % (ins.mnemonic, ins.op_str)).strip()
        if (ins.mnemonic.startswith("j") or ins.mnemonic == "loop") and ins.op_str.startswith("0x"):
            targets.add(int(ins.op_str, 16) - org)
        for a in here:                                  # a table's address in an operand: data from there
            if relto.get(a) is not None and ins.mnemonic != "call" and off < relto[a] - val < n:
                (targets if ins.mnemonic in ("lea", "push", "mov") and "ptr" not in ins.op_str else datas).add(relto[a] - val)
        rows.append((off, txt + ("  ; " + rel[here[0]] if here and rel[here[0]] else "")))
        off += ins.size
    return rows


def check_speed(lines):
    """Stop on a `speed` line that is no `speed FUNC [on|off] [ncolor=on|off]` (one of the two at least), or whose
    ncolor= has no hook in this build."""
    for x in lines:
        if x.split()[:1] != ["speed"]:
            continue
        if not re.fullmatch(r"speed\s+\S+(\s+(on|off)(\s+ncolor=(on|off))?|\s+ncolor=(on|off))(\s+#.*)?\s*", x):
            sys.exit("c2force: %r: want `speed FUNC on|off`, `speed FUNC on|off ncolor=on|off` or `speed FUNC "
                     "ncolor=on|off`" % x)
        if " ncolor=" in x and not c2trace.force_point("speed_ncolor"):
            sys.exit("c2force: %r: ncolor= is not ported to c2 %s (only cl 17.00.61030's x86 compiler, --c2 17.00-x86)" %
                     (x, c2trace.c2build.name()))


def compile17(src, cl, keep, lines):
    """One traced compile with the lines forced (none: stock code) -> (log, object)."""
    import c2force
    check_speed(lines)
    for x in lines:
        c2force.name_limits("a directive", x)
    os.makedirs(keep, exist_ok=True)
    path = False
    if lines:
        path = os.path.join(keep, "c2force.txt")
        with open(path, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md \"cl 17.00\")\n")
            f.writelines(x + "\n" for x in lines)
    _, _, rc, out, log = c2trace.run_trace(src, [], cl, keep=keep, quiet=True, func=False, force=path)
    obj = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj")
    if rc or not os.path.exists(obj) or not os.path.getsize(obj):
        if path:
            os.environ["C2FORCE"] = path
        c2force.compile_failed(out, rc or 1, keep)
    check_supported(log, lines)
    return log, obj


BATCH_MAX = 64          # files per cl process: more gain little (docs/c2/c2force.md "Several files in one process")
BATCH_NOT = set()       # kinds a batch does not take (compiled one by one): none is known to differ
# flags a batch does not take (one file for all, child processes, or c2 working elsewhere): compiled one by one
BATCH_FLAGS = re.compile(r"[-/](GL|LTCG|MP\d*|Z[iI]|Gm|Y[cuX].*|Fp.*|FR.*|Fr.*|analyze.*|clr.*|Fe.*|Fm.*|LD.*|link)$")


def batch_point():
    """_InvokeCompilerPassW's VA when this build is proven for several files in one process, else None."""
    return c2trace.force_point("invoke")


def _response(args):
    """The text of a cl response file: one argument a line, quoted where it has a blank."""
    out = []
    for a in args:
        if re.search(r"\s", a):
            a = '"%s"' % (a + "\\" if a.endswith("\\") else a)
        out.append(a)
    return "\r\n".join(out) + "\r\n"


def batch_logs(text):
    """({section: log} of the files of a batch log that can be trusted, the sections at fault, the one c2 was in when the
    process ended or None). A file is `# file S NAME` .. `# file S end rc 0` with its `# end seq` line; one after a file
    whose c2 failed or faulted in the same process is not trusted (it may have found leftovers) and not at fault."""
    out, cur, rows, bad, seen = {}, None, [], set(), set()
    for ln in text.splitlines(True):
        m = re.match(r"# file (\d+) (?:end rc ([0-9a-f]+)$)?", ln)
        if m and m.group(2) is None:
            cur, rows = int(m.group(1)), []
            seen.add(cur)
        elif m and cur == int(m.group(1)):
            body = "".join(rows)
            if m.group(2) != "0" or "\n# exception" in body or "\n# end seq " not in body or cur in out:
                bad = bad or {cur}
                out.pop(cur, None)                # (a section seen twice: neither)
            elif cur and not bad:
                out[cur] = body
            cur = None
        elif cur is not None:
            rows.append(ln)
    if cur is not None and not bad:
        bad = {cur}
    return out, bad, seen, cur


def _batch(jobs, cl, timeout, errs):
    """One cl process over jobs [(k, src, lines, keep)] -> ({k: (log, object)}, the k at fault for what is missing, the k
    c2 was in when the process was killed at the timeout or None)."""
    d = tempfile.mkdtemp(prefix="c2batch_")
    try:
        ff, cfg, log, rsp = (os.path.join(d, x) for x in ("c2force.txt", "c2trace.cfg", "c2trace.log", "cl.rsp"))
        objs = {}
        with open(ff, "w", encoding="utf-8") as f:
            for k, src, lines, keep in jobs:
                os.makedirs(keep, exist_ok=True)
                objs[k] = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj")
                for x in (objs[k], os.path.join(keep, "c2trace.log")):
                    if os.path.exists(x):
                        os.remove(x)
                f.write('file "%s" "%s"\n' % (c2trace.msvc.winpath(src), c2trace.msvc.winpath(objs[k])))
                f.writelines(x + "\n" for x in lines)
        ik = (c2trace.c2build.name(), c2trace.ORIG_C2)
        img = c2trace._IMAGES.get(ik) or c2trace.Image("c2")
        c2trace._IMAGES[ik] = img
        hooks = c2trace.force_hooks(img, [], [], ff) + [dict(c2trace.parse_hook(img, batch_point()), batch=True)]
        c2trace.write_cfg(cfg, img, hooks, func=False, forced=True)
        args = c2trace.msvc.convert(["/nologo", "/c", "/O2"] + list(cl)) + [
            # the listing as run_trace asks for it: without one, c2's tuples carry other line numbers (`L<a>` sites move)
            "/FAsc"] + [x + c2trace.msvc.winpath(d) + "\\" for x in ("/Fa", "/Fo")] + [
            c2trace.msvc.winpath(src) for _k, src, _l, _d in jobs]
        text = _response(args)
        with open(rsp, "wb") as f:
            f.write(text.encode("ascii") if text.isascii() else b"\xff\xfe" + text.encode("utf-16-le"))
        c2trace.ccache.disk_guard(d)
        hung, said = False, ""
        try:
            _rc, said = c2trace.run_tool(["@" + c2trace.msvc.winpath(rsp)], timeout=timeout, extra_env={
                k: c2trace.msvc.winpath(v) for k, v in (("C2TRACE_CFG", cfg), ("C2TRACE_LOG", log), ("C2FORCE", ff))})
        except subprocess.TimeoutExpired:
            hung = True
        c2trace.ccache.disk_guard(d, when="after a compile")
        c2trace.STATS["compiles"] += 1
        text = open(log, errors="replace").read() if os.path.exists(log) else ""
        if text and not re.search(r"^# batch hook \d+ reset \d+$", text, re.M):
            sys.exit("c2force: the installed c2trace.dll cannot compile several files in one process: run `uv run "
                     "tools/c2build.py setup --c2 %s` and try again" % c2trace.c2build.name())
        done, bad, seen, at = batch_logs(text)
        res = {}
        for s, (k, _src, lines, keep) in enumerate(jobs, 1):
            if s not in done or not os.path.exists(objs[k]) or not os.path.getsize(objs[k]):
                continue
            check_supported(done[s], lines)
            with open(os.path.join(keep, "c2trace.log"), "w", errors="replace") as f:
                f.write(done[s])
            with open(os.path.join(keep, "c2force.txt"), "w") as f:
                f.writelines(x + "\n" for x in lines)
            res[k] = (done[s], objs[k])
        if not bad:                               # c2 never saw it: a front-end error
            bad = {s for s in range(1, len(jobs) + 1) if s not in seen}
        for k, src, _l, _d in jobs:
            if k not in res:                      # what cl said about that source, for `single`'s message
                errs[k] = [x.strip() for x in said.splitlines() if re.search(r"\berror [CD]\d{4}\b", x) and
                           os.path.basename(src).lower() in x.lower()]
        return res, {jobs[s - 1][0] for s in bad if s}, jobs[at - 1][0] if hung and at else None
    finally:
        shutil.rmtree(d, ignore_errors=True)


def compile_many(jobs, cl, procs=1, batch=BATCH_MAX, timeout=None):
    """compile17 for many files with the same flags: jobs [(src, lines, keep), ...] -> [(log, object), ...] in that order,
    each what compile17(src, cl, keep, lines) gives (the same object, relocations and events), with up to `batch` files
    in one cl process and `procs` processes at a time. The same source may come many times. A keep directory per job.
    A file that did not come back from its process is compiled again: the one at fault (it does not compile, c2 died in
    it) by compile17, those it took with it in a new process. When compile17 fails too, its entry is (the message, None) and the others are unaffected. timeout: seconds for one process; the file c2 was in then
    gives (message, None). Line kinds in BATCH_NOT, flags BATCH_FLAGS names and builds without a proof (batch_point) are
    compiled one by one. Batch results are neither read from nor written to the compile cache."""
    import concurrent.futures as cf
    jobs = [(k, os.path.abspath(src), list(lines), c2trace.keep_path(keep)) for k, (src, lines, keep) in enumerate(jobs)]
    dirs = [os.path.realpath(j[3]) for j in jobs]
    if len(set(dirs)) != len(dirs):
        raise ValueError("compile_many: one keep directory per job (their objects would overwrite each other)")
    for j in jobs:
        check_speed(j[2])
        if any("\n" in x or x.split()[:1] == ["file"] for x in j[2]):
            raise ValueError("compile_many: a line is one directive, and `file` lines are written here")
    res, errs, was = {}, {}, os.environ.get("C2FORCE")

    def single(j):
        k, src, lines, keep = j
        try:
            res[k] = compile17(src, cl, keep, lines)
        except SystemExit as e:
            res[k] = ("compile failed (%s)\n%s" % (e.code, "\n".join(errs.get(k, []))), None)

    def run(group):
        """One process after another until every file of the group is done or sent to `single`."""
        alone = []
        while len(group) > 1:
            got, bad, hung = _batch(group, cl, timeout, errs)
            res.update(got)
            if hung is not None:
                res[hung] = ("c2 ran over %g s with this file and these lines" % timeout, None)
            left = [j for j in group if j[0] not in res]
            alone += [j for j in left if j[0] in bad]
            group = [j for j in left if j[0] not in bad]
            if len(group) == len(left) and hung is None:     # nobody at fault: no second try as a batch
                break
        return alone + group
    can = batch_point() and not any(BATCH_FLAGS.match(x) for x in cl) and not any(
        os.environ.get(x) for x in ("C2FORCE_MORE", "C2FEED", "C2TRACE_LTCG"))      # (what run_trace adds to a compile)
    many = [j for j in jobs if can and not any(x.split()[:1] and x.split()[0] in BATCH_NOT for x in j[2])]
    alone = [j for j in jobs if j not in many] if len(many) < len(jobs) else []
    n = max(1, min(batch, -(-len(many) // max(1, procs))))
    with cf.ThreadPoolExecutor(max(1, procs)) as ex:
        for x in ex.map(run, [many[i:i + n] for i in range(0, len(many), n)]):
            alone += x
        list(ex.map(single, alone))
    if was is None:                                   # (compile17 names the file of a failed compile there)
        os.environ.pop("C2FORCE", None)
    else:
        os.environ["C2FORCE"] = was
    return [res[j[0]] for j in jobs]


def check_supported(log, lines=()):
    """Stop when the traced c2 did not know a line's kind (`# c2force N unsupported LINE`): the installed c2trace.dll is
    older than the tools, and a compile without that line would be judged as if it had applied (a prove_layout run
    reported `proven` for a countsmap line the DLL had skipped)."""
    bad = re.findall(r"^# c2force \d+ unsupported (.*)$", log or "", re.M)
    if any(" ncolor=" in x for x in lines) and not re.search(r"^# c2force \d+ directive speed .* ncolor=", log or "", re.M):
        bad += [x for x in lines if " ncolor=" in x]    # (an older DLL reads the on|off and drops the rest)
    over = re.findall(r"^# c2force \d+ bad \((too many .*)\)$", log or "", re.M)
    if over:                                    # (said once per dropped line: a compile without them proves nothing)
        sys.exit("c2force: %d directive line(s) dropped, nothing forced by them: %s" % (len(over), "; ".join(sorted(set(over)))))
    long_ = re.findall(r"^# c2force \d+ bad \((.* longer than (\d+) characters)\)$", log or "", re.M)
    if long_:                                   # (c2force stops on a line past today's limits itself: name_limits)
        import c2force
        old = any(w.startswith(("FUNC", "a callee name")) and int(n) < c2force.FUNC_MAX for w, n in long_)
        sys.exit("c2force: the traced c2 did not read %d directive line(s): %s%s" % (
            len(long_), "; ".join(sorted(set(w for w, _n in long_))), ". Its c2trace.dll is older than these tools, which take "
            "a function name of %d characters: run `C2_BUILD=%s uv run tools/c2trace.py install` and try again" % (
                c2force.FUNC_MAX, c2trace.c2build.name()) if old else ""))
    if any(x.split()[:1] == ["conv"] and " params" in x for x in lines) and re.search(
            r"^# c2force \d+ bad \(conv: params\)$", log or "", re.M):
        bad += [x for x in lines if x.split()[:1] == ["conv"] and " params" in x]
    if bad:
        sys.exit("c2force: the traced c2 does not know %s; its c2trace.dll is older than these tools: run "
                 "`uv run tools/c2build.py setup --c2 %s` (or `C2_BUILD=%s uv run tools/c2trace.py install`) and try "
                 "again" % ("; ".join(sorted(set(x.strip() for x in bad))), c2trace.c2build.name(), c2trace.c2build.name()))


def flow_note(row):
    """What `call 0` of a cse site means: GoptCantCse said "nothing forbids it", so the expression was combined."""
    m = re.search(r" cse \S+ call ([0-9a-f]+)$", row)
    return "" if not m else "   (combined: `off` computes it again here)" if int(m.group(1), 16) == 0 else \
        "   (not combined: c2 may not)"


def events(log):
    """({line index: [(status, text)]}, [the lists' rows])."""
    ev, rows = collections.defaultdict(list), []
    for ln in log.splitlines():
        m = re.match(r"# c2force (\d+) (\S+) ?(.*)$", ln)
        if m and m.group(2) != "directive":
            ev[int(m.group(1))].append((m.group(2), m.group(3)))
        elif re.match(r"# c2force (?:block|flow|inline-\w+|counter|counts|ncol) ", ln):
            rows.append(ln[len("# c2force "):])
    return ev, rows


def summary(rec, log):
    """The closing lines of a report: how many directives did what, each one that did nothing, a dropped profile."""
    n = collections.Counter(r["status"] for r in rec if r["status"] != "list")
    out = ["# SUMMARY: " + ", ".join("%d %s" % (n[k], k) for k in ("applied", "same", "refused", "not reached", "BAD") if n[k])] \
        if n else []
    for r in rec:
        if r["status"] in ("refused", "not reached", "BAD"):
            why = next((e.partition(" ")[2] for e in r["events"] if e.split()[0] in ("refused", "bad", "unsupported")), "")
            out.append("#   %s: %s%s" % (r["status"].upper(), r["line"][:200], "   (%s)" % why[-200:] if why else ""))
    if "c2 dropped the profile" in log:
        out.append("#   " + DROPPED)
    if any(r["line"].split()[0] == "spill" and r["status"] == "applied" for r in rec):
        out.append("# NOTE: a value whose register `spill` took may take one from a neighbour instead (NColTryToImproveAllocation), "
                   "even while others are free: `ncolsteps.py SRC --func F --directives FILE --lost` lists each loss (x86)")
    return out


def expand_sswaps(lines, src, cl, keep, fn, compile_fn=None):
    """`sswap FUNC A B` -> two slot lines: each variable at the other's offset in the frame the other lines give. The
    offsets are the DLL's own list, in its refusal of a slot line that names no element."""
    probe = [x for x in lines if x.split()[0] != "sswap"] + ["slot %s no!such!element 0" % fn]
    log, _ = compile_fn(probe, keep) if compile_fn else compile17(src, cl, keep, probe)
    m = re.search(r"missing \(no frame element of that name; the (\d+) elements: (.*)\)$", log, re.M)
    at = [x.rpartition("@")[::2] for x in (m.group(2).split() if m else [])]
    if m and len(at) != int(m.group(1)):
        sys.exit("c2force: sswap: frame element list truncated (%d of %s)" % (len(at), m.group(1)))

    def find(v):
        if v.startswith("@") and v[1:].isdigit():
            idx = int(v[1:])
            hit = [at[idx]] if 0 <= idx < len(at) else []
        else:
            hit = [(n, o) for n, o in at if n == v] or (
                [(n, o) for n, o in at if n.lstrip("_").split("$")[0] == v.lstrip("_").rstrip("$")]
                if "$" not in v.rstrip("$") else [])
        if len(hit) != 1:
            sys.exit("c2force: sswap %s: %s" % (v, "several elements of that name" if hit else "no such frame element (%s)" %
                                                 " ".join(n for n, _ in at)))
        return hit[0]
    out = []
    for x in lines:
        f = x.split()
        if f[0] == "sswap":
            (a, oa), (b, ob) = find(f[2]), find(f[3])
            out += ["slot %s %s %s" % (fn, a, ob), "slot %s %s %s" % (fn, b, oa)]
        else:
            out.append(x)
    return out


NAMES_PROBE = "no!such!element"     # (no frame element has this name: the DLL answers a slot line for it with its list)
NAMES_REG = "no!such"               # (no register has this name: the DLL answers a reg line with the candidate, unchanged)
NAMES_HEAD = "# names %s: %d frame element(s), %d register candidate(s); webs and tuples in hex"
MAXFD = 512                         # reg lines the DLL takes (c2trace.py MAXFD)


def names(fn, lines, compile_fn):
    """Every name a c2force line of function fn (c2's name of it) can use, in the build `lines` give (a marker's own
    lines; none: the stock build) -> (frame rows, candidate rows, notes).
      frame row  (NAME, OFFSET, SIZE, INDEX)   one per stack element the frame packer placed, in the packer's element
                 order (INDEX: a slot line's @INDEX); NAME as a slot / sswap / corder line takes it; OFFSET after the
                 lines' own slot moves
      candidate  (NAME, WEB, FIRST, LAST, REG, K)   one per region NColor allocated, in the order it took them: NAME as a
                 reg / spill / prio line takes it, WEB the lifetime's number, FIRST and LAST the region's tuple numbers
                 (three hex strings), REG the register it had after the lines' own reg / spill lines ("spilled": none),
                 K its place among the rows of that NAME (`reg FUNC NAME#K REG`)
    compile_fn(lines, tag) -> the traced log of one forced compile. Nothing is forced beyond `lines`: the two probe
    lines are refused by the DLL before it changes anything (a slot line for an element that does not exist, a reg line
    for a register that does not exist), and the second compile's slot lines name each element's own offset (`same`).
    One compile, two when the frame has elements (their sizes). A refused line among `lines` changes nothing here; the
    notes begin with every line of `lines` that did not apply (line_notes): the lists are then of the build without it."""
    def mine(x):
        return same_func(x, fn)
    asked = [x for x in lines if x.split()[:1] not in (["names"], ["numbers"])]
    probe, notes = asked + ["slot %s %s 0" % (fn, NAMES_PROBE)], []
    star = sum(x.split()[:1] == ["reg"] for x in asked) < MAXFD
    if star:
        probe.append("reg %s * %s" % (fn, NAMES_REG))
    else:
        notes.append("%d reg lines or more: only the candidates they name are listed" % MAXFD)
    log = compile_fn(probe, "names")
    notes = line_notes(asked, log, "names") + notes
    slot = re.compile(r"^# c2force \d+ (applied|same|refused) (\S+) (\S+) elem (\d+) size (-?\d+) (-?\d+)(?: -> (-?\d+))?", re.M)

    def sizes(text, size, moved):
        for st, f, _nm, e, sz, _off, to in slot.findall(text):
            if mine(f):
                size[int(e)] = int(sz)
                if st == "applied" and to:
                    moved[int(e)] = int(to)
    frame, size, moved = [], {}, {}
    m = next((x for x in re.finditer(r"^# c2force \d+ refused (\S+) %s elem -1: missing \(no frame element of that name; "
                                     r"the (\d+) elements: (.*)\)$" % re.escape(NAMES_PROBE), log, re.M) if mine(x.group(1))), None)
    if not m:
        notes.append("no frame list: c2's frame packer placed no element for this function (every value is in a "
                     "register, a parameter read where the caller put it, or the packer never ran)")
    else:
        at = [x.rpartition("@")[::2] for x in m.group(3).split()]
        if len(at) != int(m.group(2)):
            notes.append("the DLL's element list is cut short: %d of %s elements" % (len(at), m.group(2)))
        sizes(log, size, moved)
        need = [k for k in range(len(at)) if k not in size]
        if need:
            # (after the lines' own: an element one of them moves is answered `duplicate`, with its size)
            sizes(compile_fn(asked + ["slot %s @%d %s" % (fn, k, at[k][1]) for k in need], "names2"), size, {})
        frame = [(n, moved.get(k, int(o)), size.get(k), k) for k, (n, o) in enumerate(at)]
    cands, seen, count = [], {}, collections.Counter()
    for st, f, var, web, gr, had, to, first, last in re.findall(
            r"^# c2force \d+ (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #\d+ (\S+)"
            r"(?: -> (\S+)| want \S+)? avail \S+ tup ([0-9a-f]+) ([0-9a-f]+)", log, re.M):
        if not mine(f):
            continue
        reg = to if st == "applied" and to else had
        row = [var, web, first, last, "spilled" if reg.startswith("r#") else reg, 0]
        if (gr, first) in seen:                       # c2 asked again for a region (after a spill line took its register)
            cands[seen[gr, first]][4] = row[4]
            continue
        count[var] += 1
        row[5] = count[var]
        seen[gr, first] = len(cands)
        cands.append(row)
    if not cands:
        notes.append("no register candidates: NColor allocated no region in this function (compiled without "
                     "optimisation, or it has no value to keep in a register)")
    return frame, [tuple(x) for x in cands], notes


def names_text(fn, frame, cands, notes):
    """The listing `names:` prints: the head line, `frame NAME OFFSET SIZE @INDEX` per element, `cand NAME WEB FIRST LAST
    REG|spilled #K` per candidate, then `# note: ...` lines. Always the head line, also when both lists are empty."""
    return ([NAMES_HEAD % (fn, len(frame), len(cands))] +
            ["frame %s %d %s @%d" % (n, o, "?" if s is None else s, k) for n, o, s, k in frame] +
            ["cand %s %s %s %s %s #%d" % c for c in cands] + ["# note: " + x for x in notes])


def same_func(a, b):
    """Two spellings of one function's name: the DLL takes `f` for c2's `_f`."""
    return a == b or a == "_" + b or "_" + a == b


def order_status(line, log):
    """(status, why) of an `order` / `hold` line the DLL logged no event for, from the picks of its region (`# c2force
    pick FUNC R LEX`, logged for every region a line names): same when the region issued the chain's nodes in the
    chain's order by itself, else not reached, with the reason (no such region, no node of that lex)."""
    w = line.replace("<", " ").split()
    try:
        f, r, chain = w[1], int(w[2]), [int(x) for x in w[3:]]
    except (IndexError, ValueError):
        return "not reached", ""
    picks = [int(l) for g, q, l in re.findall(r"^# c2force pick (\S+) (\d+) (\d+)$", log, re.M) if same_func(g, f) and int(q) == r]
    if not picks:
        return "not reached", "no scheduling region %d was scheduled in %s" % (r, f)
    gone = [x for x in chain if x not in picks]
    if gone:
        return "not reached", "region %d has no node of lex %s: its %d node(s) are lex %d..%d" % (
            r, ", ".join(map(str, gone)), len(picks), min(picks), max(picks))
    at = [picks.index(x) for x in chain]
    return ("same", "") if at == sorted(at) else ("not reached", "")


def stage_notes(notes, log):
    """What a refused layout or slot line says about the lines before it. c2 allocates registers (reg, prio, spill,
    unspill, recalc), then packs the frame (slot and the colour kinds), then merges tails and jumps over the final code,
    and only then is the layout read: so the block count is that of the build the other lines give, and a spilled value's
    home is a frame element only in a build whose register lines spill it."""
    more = []
    for f in sorted(set(re.findall(r"^refused: layout (\S+) .*\(.*no such block\)$", "\n".join(notes), re.M))):
        nb = len(set(n for g, n in re.findall(r"^# c2force block (\S+) (\d+) ", log, re.M) if same_func(g, f)))
        more.append("layout %s: %d block(s) where the layout is read, which is after the registers, the frame and the tail "
                    "merges: every other line can change the count, and the layout changes no name. Another count than "
                    "the build the line was written on: a reg / prio / spill / slot line took effect differently (a note "
                    "above, or a name that now names another value): compare that build's cand and frame rows" % (f, nb))
    if any(re.match(r"refused: (?:slot|sswap|corder|cwidth) .*no frame element of that name", x) for x in notes):
        more.append("slot: a value's home (tvN: the home of candidate tN; a variable's own NAME$scope) is an element only "
                    "in a build whose reg / prio / spill lines leave it without a register: when the cand rows equal the "
                    "other build's (REG and spilled too), the element is there")
    return more


DROPPED = "PROFILE DROPPED: the counts do not fit the function's flow graph, so c2 compiled it without them"


def line_notes(asked, log, what):
    """The notes of a `names` / `numbers` listing about the lines it was given: one per line the forced compile refused
    or did not reach (status(); an order / hold line without an event by order_status), under a first one that counts
    them, and one when c2 dropped the profile. None when every line applied: the listing is of the build they give."""
    ev, _rows = events(log)
    out, n = [], 0
    for k, x in enumerate(asked):
        kind = x.split()[0]
        if kind in LISTS:
            continue
        n += 1
        es = ev.get(k, [])
        st = status(kind, es)
        why = next((t for w, t in es if w in ("refused", "bad", "unsupported")), "")
        if kind in ("order", "hold") and not es:
            st, why = order_status(x, log)
        if st in ("refused", "not reached", "BAD"):
            out.append("%s: %s%s" % (st, x[:200], "   (%s)" % why[-200:] if why else ""))
    if out:
        out.insert(0, "%d of %d line(s) did not apply: these are the %s of the build without them" % (len(out), n, what))
        out += stage_notes(out, log)
    if "c2 dropped the profile" in log:
        out.append(DROPPED)
    return out


NUMBERS_HEAD = "# numbers %s: %d block(s), %d counter(s), %d scheduling region(s), %d flow site(s)"
NUMBERS_LEX = (65001, 65002)        # (no region has nodes of these lex numbers: an order line for them changes no pick,
MAXFO = 512                         #  and the DLL then logs every pick of its region; c2trace.py MAXFO: order / hold lines)
MAXCN = 256                         # counts / countslog / countsmap lines the DLL takes
NUMBERS_ROUNDS = 16                 # compiles for the regions, MAXFO of them each, before the list is cut


def numbers(fn, lines, compile_fn):
    """What a c2force line of function fn (c2's name of it) addresses by number, in the build `lines` give (none: the
    stock build) -> (blocks, counters, regions, sites, notes).
      block    (N, LINE, INSTRS, END, TARGET)   c2's blocks at the layout, as `layout FUNC ORDER` numbers them: the first
               source line (relative to the function), the instruction count, how it ends (jcc, jmp, falls, ends) and
               the block a jump goes to ("-": none; "end" / "out": no block)
      counter  (OWNER, COPY, KIND, KEY, IDS, TAKEN, FALLS)   the profile counters a `counts` line can set: OWNER the
               function whose line takes the key (fn, or a helper inlined into it), COPY "cK" for the helper's K-th
               inlined copy ("-": the function itself), KIND branch (KEY `L<line>#k`, IDS `@T,@F`, TAKEN and FALLS
               the lines of its two targets) or probe:TYPE / switch / call / op (KEY `L<line>`, IDS `@ID` or `v@ID`)
      region   (R, NODES, FIRST, LAST, ISSUE)   the scheduling regions, as `order FUNC R ..` numbers them: how many
               nodes c2 issued, their lowest and highest lex, and the lex numbers in the order they were issued
      site     (KIND, SITE, VISITS)   the flow sites (cse, copyprop, tailmerge, codemotion, blockmove, headmerge, ftail,
               crossjump) in the order c2 first met them, SITE as a line of that kind takes it, and how often c2 came
    compile_fn(lines, tag) -> the traced log of one forced compile. Nothing is forced beyond `lines`: the lines added are
    list kinds (blocks, flowlog, countslog *) and one `order FUNC R 65001 < 65002` per region, which names no node. One
    compile; one more (with `countsmap`) for the counters when no line gives fn a profile; one more per MAXFO regions."""
    def mine(x):
        return same_func(x, fn)

    def has(kinds):
        return any(w[0] in kinds and len(w) > 1 and mine(w[1]) for w in (x.split() for x in asked))
    asked = [x for x in lines if x.split()[:1] not in (["names"], ["numbers"])]
    notes, probe = [], list(asked)
    if not has(("layout", "blocks")):
        probe.append("blocks " + fn)
    if not has(("flowlog",)):
        probe.append("flowlog " + fn)
    ncn = sum(x.split()[0] in ("counts", "countslog", "countsmap") for x in asked)
    profiled = has(("counts",))
    if profiled and ncn < MAXCN and "countslog *" not in [" ".join(x.split()) for x in asked]:
        probe.append("countslog *")
    room = MAXFO - sum(x.split()[0] in ("order", "hold") for x in asked)

    def window(lo):
        return ["order %s %d %d < %d" % ((fn, r) + NUMBERS_LEX) for r in range(lo, lo + room)]
    log = compile_fn(probe + window(0), "numbers")
    notes += line_notes(asked, log, "numbers")
    blocks = {}
    for f, n, line, cnt, end, to, tail, _kind in re.findall(
            r"^# c2force block (\S+) (\d+) line (\d+) instrs (\d+) (jcc|jmp|falls|ends)(?: -> (-?\d+)( end| out)?| kind ([0-9a-f]+))",
            log, re.M):
        if mine(f) and int(n) not in blocks:
            blocks[int(n)] = (int(n), int(line), int(cnt), end, tail.strip() or to or "-")
    if not blocks:
        notes.append("no block list: c2 did not reach its layout for this function")
    clog = log
    if not profiled and not has(("countsmap",)):
        if ncn < MAXCN:
            clog = compile_fn(asked + ["countsmap " + fn], "numbers_counts")
            notes.append("no counts line for %s among the lines: its counters are those of a compile with `countsmap %s` "
                         "added (the numbering a counts line's compile has). The copies of inlined helpers have counters "
                         "only in a compile with a counts line" % (fn, fn))
        else:
            notes.append("no counters: %d counts / countslog / countsmap lines already" % MAXCN)
    counters, copy = [], None
    for ln in clog.splitlines():
        if not ln.startswith("# c2force count") and not ln.startswith("# c2force value "):
            continue
        m = re.match(r"# c2force countscopy (\S+) c(\d+) ctx \S+ in (\S+)$", ln)
        if m:                                        # (the copy's rows follow under `counts H: an inlined copy in F`,
            copy = (m.group(1), "c" + m.group(2), mine(m.group(3)))      # up to its `countsset H cK` line)
            continue
        if ln.startswith("# c2force countsset "):
            copy = None
            continue
        m = re.match(r"# c2force counter (\S+) branch (L\d+#\d+) (@-?\d+,@-?\d+) status -?\d+ taken->L(-?\d+) falls->L(-?\d+)", ln)
        row = m and (m.group(1), "branch", m.group(2), m.group(3), "L" + m.group(4), "L" + m.group(5))
        if not m:
            m = re.match(r"# c2force counter (\S+) probe type ([0-9a-f]+) op \S+ kind \S+ (L\d+) (@-?\d+)", ln)
            row = m and (m.group(1), "probe:" + m.group(2), m.group(3), m.group(4), "-", "-")
        if not m:
            m = re.match(r"# c2force value (\S+) (switch|call|op) (L\d+) (v@\d+) ", ln)
            row = m and (m.group(1), m.group(2), m.group(3), m.group(4), "-", "-")
        if not m:
            continue
        if copy and copy[0] == row[0]:
            if copy[2]:
                counters.append((row[0], copy[1]) + row[1:])
        elif mine(row[0]) and (row[0], "-") + row[1:] not in counters:
            counters.append((row[0], "-") + row[1:])
    if not counters and not any(x.startswith("no counters") for x in notes):
        notes.append("no counters: c2 placed none in this function")
    picks, lo = collections.defaultdict(list), 0

    def read(text):
        for f, r, l in re.findall(r"^# c2force pick (\S+) (\d+) (\d+)$", text, re.M):
            if mine(f):
                picks[int(r)].append(int(l))
    read(log)
    if room < 1:
        notes.append("%d order / hold lines already: only the regions they name are listed" % MAXFO)
    for _k in range(NUMBERS_ROUNDS - 1):
        if room < 1 or lo + room - 1 not in picks:
            break
        lo += room
        read(compile_fn(asked + window(lo), "numbers_r%d" % lo))
    else:
        if room > 0 and lo + room - 1 in picks:
            notes.append("more than %d scheduling regions: the first %d are listed" % (lo + room, lo + room))
    regions = [(r, len(v), min(v), max(v), ",".join(map(str, v))) for r, v in sorted(picks.items())]
    if not regions:
        notes.append("no scheduling regions: c2's scheduler did not run for this function (compiled without "
                     "optimisation or for size, or this build has no order point)")
    sites = collections.OrderedDict()
    for f, kind, site in re.findall(r"^# c2force flow (\S+) (\w+) (L\S+) (?:call|walk|size|pull)\b", log, re.M):
        if mine(f):
            sites[kind, site] = sites.get((kind, site), 0) + 1
    for f, n, kind in re.findall(r"^# c2force flow (\S+): more than (\d+) (\w+) sites, the rest not named$", log, re.M):
        if mine(f):
            notes.append("more than %s %s sites: the first %s are listed" % (n, kind, n))
    return ([blocks[k] for k in sorted(blocks)], counters, regions, [k + (v,) for k, v in sites.items()], notes)


def numbers_text(fn, blocks, counters, regions, sites, notes):
    """The listing `numbers:` prints: the head line, `block N LINE INSTRS END TARGET`, `counter OWNER COPY KIND KEY IDS
    TAKEN FALLS`, `region R NODES FIRST LAST ISSUE-ORDER`, `site KIND SITE VISITS`, then `# note: ...` lines."""
    return ([NUMBERS_HEAD % (fn, len(blocks), len(counters), len(regions), len(sites))] +
            ["block %d %d %d %s %s" % b for b in blocks] + ["counter %s %s %s %s %s %s %s" % c for c in counters] +
            ["region %d %d %d %d %s" % r for r in regions] + ["site %s %s %d" % x for x in sites] +
            ["# note: " + x for x in notes])


def status(kind, es):
    """applied / same / refused / bad / not reached, from the DLL's events for one line (the DLL names the kind instead
    of `applied` for prio, spill and unspill lines: a changed word is an application)."""
    got = [w for w, _ in es]
    if not es:
        return "not reached"
    if "bad" in got or "unsupported" in got:
        return "BAD"
    if kind == "counts" and any(w == "applied" and " inlined into " in t for w, t in es):
        got = [w for w, t in es if not (w == "refused" and t.split(": ", 1)[-1].startswith("no entry count"))]
    if kind == "counts" and "refused" in got:           # point 4: c2 dropped the profile it was given (a helper's line:
        return "refused"                                # its inlined copies were given theirs, its own body none)
    if kind == "speed" and any("(ncolor= waits" in t for _w, t in es) and not any(" ncolor=" in t for _w, t in es):
        return "not reached"                            # the on|off was done, but NColor never ran for the function
    if kind == "frame" and set(got) == {"entered"}:      # the decision was never reached: no such frame for this function
        return "refused" if es[-1][1].endswith(" on") else "same"
    if kind == "shrinkwrap" and set(got) == {"entered"}:  # MdmGenProlog did not ask MdmCanShrinkWrap (or MscShrinkWrap
        return "same"                                    # placed nothing): every register is saved at the entry
    if "applied" in got or {"prio", "spill", "unspill", "issued"} & set(got):
        return "applied"
    return "refused" if "refused" in got else "same" if "same" in got else got[0]


def diff_rows(a, b, exact=False):
    """Rows only on one side, without their offsets; jump targets are ignored unless exact (then symbols are)."""
    strip = [[re.sub(r"  ; .*", "", t) if exact else re.sub(r"^(j\w+|loop|dd) 0x[0-9a-f]+", r"\1", t) for _, t in x]
             for x in (a, b)]
    return [x for x in difflib.unified_diff(strip[0], strip[1], lineterm="", n=0) if x[:1] in "+-" and x[:3] not in
            ("+++", "---")]


def run_both(driver, objs, keep, arch):
    """Link each object (and DRIVER, unless it is '-': the source has its own main) and run it: [(rc, output)]."""
    import c2force
    if arch == "x64":
        if driver != "-":
            return c2force.run_check64(driver, objs, keep)
        libs = ["/LIBPATH:" + c2force.K32, "/NODEFAULTLIB:uuid.lib"]
    else:                                             # (the 2012 tree has no Windows SDK of its own: the 2005 one's)
        libs = ["/LIBPATH:" + p for p in glob.glob(os.path.join(c2trace.ROOT, "work", "toolchain", "vs2005*", "SDK", "Lib"))[:1]]
    d = os.path.join(keep, "run")
    os.makedirs(d, exist_ok=True)
    extra = []
    if driver != "-":
        extra = [os.path.join(d, "driver.obj")]
        rc, out = msvc.run("cl", ["/nologo", "/c", "/O2", "/EHsc", "/Fo" + extra[0], os.path.abspath(driver)], capture=True)
        if rc:
            sys.exit("c2force: driver compile failed\n" + out[-1500:])
    res = []
    for k, o in enumerate(objs):
        exe = os.path.join(d, "p%d.exe" % k)
        rc, out = msvc.run("link", ["/nologo", "/OUT:" + exe] + libs + extra + [o], capture=True)
        if rc:
            sys.exit("c2force: link failed\n" + out[-1500:])
        e = msvc.env()
        msvc.ensure_wine(e)
        with tempfile.TemporaryFile() as f:
            p = subprocess.run(([] if msvc.NATIVE else ["wine"]) + [exe], env=e, stdin=subprocess.DEVNULL, stdout=f,
                               stderr=subprocess.STDOUT, timeout=300)
            f.seek(0)
            res.append((p.returncode, f.read().decode("latin-1").replace("\r\n", "\n")))
    return res


def points():
    """{name: VA} of every place the current build's force table hooks."""
    f = c2trace.c2build.table()["force"]
    out = {"reg": f["reg"]["at"], "slot": f["slot"]["at"], "colour": f["slot"]["colour"], "elem": f["slot"]["elem"]["at"],
           "layout": f["layout"][0], "speed": f["speed"][0], "conv": f["conv"][0], "order": f["order"]["at"],
           "swap": f["swap"]["at"], "pick": f["sched"]["pick"], "region": f["sched"]["region"]}
    if f.get("invoke"):                               # several files in one process: _InvokeCompilerPassW's entry
        out["invoke"] = f["invoke"]
    for k in ("spill", "fpreg", "recalcload", "recalc7"):
        if f.get(k):
            out[k] = f[k]["at"]
    if f.get("speed_ncolor"):                         # NColor's prologue, and where its two callers go on
        out.update({"speed_ncolor_%d" % (k + 1): v for k, v in enumerate(f["speed_ncolor"]["points"])})
    if f.get("shrinkwrap"):                           # shrink-wrapping: MdmGenProlog's entry, its answer, the locations
        out.update({"shrinkwrap_" + k: f["shrinkwrap"][k] for k in ("prolog", "gate", "locs")})
    if len(f["conv"]) > 5:
        out["convend"] = f["conv"][5]
    if f.get("conv_align"):
        out["convalign"] = f["conv_align"][0]
    if f.get("conv_params"):                          # the padded parameter order: RdrEntry, RdrFunction
        out.update(convparams_entry=f["conv_params"][0], convparams_call=f["conv_params"][1])
    out.update({"flow_" + k: v[0] for k, v in f["flow"].items()})
    out.update({"inline_" + k: f["inline"][k] for k in ("top", "sict", "icgd", "cc", "nodeat") if f["inline"].get(k)})
    out.update({"counts_%d" % p[1]: p[0] for p in f.get("counts", {}).get("points", [])})
    if f.get("frame"):                                # frame alignment: points 1, 2 and `pad`'s 3 to 6
        out.update({"frame_%d" % (k + 1): v for k, v in enumerate(f["frame"][:2] + f["frame"][8:11] + f["frame"][12:13])})
    return {k: int(v, 16) for k, v in out.items()}


def hookchk(build):
    """Every force point of a 17.00 build in its pristine c2.dll: whole instructions over the 5 displaced bytes, none of
    them a call (its return address would be in the stub), and no branch into them. -> problems."""
    import capstone
    import pefile
    import struct
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        from image import Image
        pe = pefile.PE(Image("c2.dll").path, fast_load=True)
        pts = points()
    finally:
        os.environ.pop("C2_BUILD")
        if old is not None:
            os.environ["C2_BUILD"] = old
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    probs, inner = [], {}
    for nm, va in pts.items():
        n = 0
        for i in md.disasm(img[va - base:va - base + 32], va):
            n += i.size
            if n >= 5:
                break
        if n < 5:
            probs.append("%s: %x does not decode" % (nm, va))
        inner.update({x: nm for x in range(va + 1, va + n)})
    nc = sorted((k, v) for k, v in pts.items() if k.startswith("speed_ncolor_"))
    if nc:                                            # 1: FUNC still in ecx, 9 bytes into NColor, before its first call;
        ent = nc[0][1] - 9                            # the others: where each `call NColor` in .text goes on
        if [(i.mnemonic, i.op_str) for i in md.disasm(img[ent - base:nc[0][1] + 4 - base], ent)] != [
                ("push", "ebp"), ("mov", "ebp, esp"), ("sub", "esp, 0x1c"), ("push", "ebx"), ("push", "esi"), ("push", "edi"),
                ("push", "8"), ("mov", "ebx, ecx")]:
            probs.append("speed_ncolor_1: %x is not after NColor's prologue" % nc[0][1])
    sec = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    if nc:
        t0 = sec.VirtualAddress
        after = {base + o + 5 for o in range(t0, t0 + sec.Misc_VirtualSize - 6) if img[o] == 0xe8 and
                 base + o + 5 + struct.unpack_from("<i", img, o + 1)[0] == ent}
        back = {v for _k, v in nc[1:]}
        for a in after:
            if a not in back and not (img[a - base] == 0x5f and a + 1 in back):    # (a `pop edi` may come first)
                probs.append("speed_ncolor: NColor called before %x, where no point puts the flag back" % a)
        if len(after) != len(back):
            probs.append("speed_ncolor: %d calls of NColor, %d points after them" % (len(after), len(back)))
    lo, hi = sec.VirtualAddress, sec.VirtualAddress + sec.Misc_VirtualSize - 6
    for o in range(lo, hi):
        b, tg = img[o], None
        if b in (0xe8, 0xe9):
            tg = base + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        elif b == 0x0f and 0x80 <= img[o + 1] <= 0x8f:
            tg = base + o + 6 + struct.unpack_from("<i", img, o + 2)[0]
        if tg in inner:
            probs.append("%x may branch into %s's displaced bytes (%x)" % (base + o, inner[tg], tg))
    for nm, va in pts.items():                        # short branches: from whole instructions near the point
        for back in range(160, 0, -1):
            seq = list(md.disasm(img[va - back - base:va + 160 - base], va - back))
            if any(i.address == va for i in seq):
                break
        for i in seq:
            if i.size == 2 and (i.mnemonic[0] == "j" or i.mnemonic.startswith("loop")) and i.op_str.startswith("0x") and \
                    inner.get(int(i.op_str, 16)) == nm:
                probs.append("%x branches into %s's displaced bytes" % (i.address, nm))
    return probs


def main(argv):
    import c2force
    ap = argparse.ArgumentParser(prog="c2force.py", usage=__doc__.split("usage: ", 1)[1])
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--force", action="append", default=[])
    ap.add_argument("--line", action="append", default=[])
    ap.add_argument("--directives")
    ap.add_argument("--asm-vs")
    ap.add_argument("--run")
    ap.add_argument("--write-directives")
    ap.add_argument("--keep")
    ap.add_argument("--json", metavar="FILE")
    tool, cl = c2trace.split_cl(argv)
    a = ap.parse_args(tool)
    arch = c2trace.c2build.get("arch")
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2force17_")
    if not a.keep:
        atexit.register(shutil.rmtree, keep, ignore_errors=True)
    src = os.path.abspath(a.src)
    _, obj0 = compile17(src, cl, os.path.join(keep, "base"), [])
    f0 = functions(obj0)
    hit = [n for n in f0 if n == a.func or n.lstrip("_") == a.func] or [n for n in f0 if a.func in n]
    if len(hit) != 1:
        sys.exit("c2force: --func %r: %s" % (a.func, "several functions: " + " ".join(hit[:8]) if hit else
                                             "no such function in the object"))
    fn = hit[0]
    lines = [line_of(x, fn) for x in a.force] + [re.sub(r"^(\S+) \.(?= |$)", r"\1 " + fn.replace("\\", r"\\"), x)
                                                 for x in a.line]
    if a.directives:
        lines += [re.sub(r"\s#.*", "", x).strip() for x in c2force.file_lines(a.directives)]
    lines = [x for x in lines if x]
    lists = [k for k in ("names", "numbers") if any(x.split()[0] == k for x in lines)]
    if lists:                           # the names / numbers of the build the other lines give (no DLL kinds)
        lines = [x for x in lines if x.split()[0] not in lists]
        if any(x.split()[0] == "sswap" for x in lines):
            lines = expand_sswaps(lines, src, cl, os.path.join(keep, "frame"), fn)
        run = lambda ls, tag: compile17(src, cl, os.path.join(keep, tag), ls)[0]     # noqa: E731
        for k in lists:
            print("\n".join(names_text(fn, *names(fn, lines, run)) if k == "names" else
                            numbers_text(fn, *numbers(fn, lines, run))))
        if not lines:
            return 0
    if not lines:
        sys.exit("c2force: nothing to force on cl 17.00 (--force, --line or --directives; --force blocks: lists a "
                 "function's blocks)")
    if any(x.split()[0] == "sswap" for x in lines):
        lines = expand_sswaps(lines, src, cl, os.path.join(keep, "frame"), fn)
    for x in lines:
        if x.split()[0] not in KINDS:
            sys.exit("c2force: %r: no such kind on cl 17.00 (%s)" % (x, " ".join(KINDS)))
        if x.split()[0] == "shrinkwrap" and not c2trace.force_point("shrinkwrap"):
            sys.exit("c2force: %r: shrinkwrap is not ported to c2 %s (only the x86 compiler, --c2 17.00-x86)" %
                     (x, c2trace.c2build.name()))
    log, obj1 = compile17(src, cl, os.path.join(keep, "forced"), lines)
    f1 = functions(obj1)
    ev, rows = events(log)
    print("%s  c2 %s (%s code)  %d directive(s)" % (fn, c2trace.c2build.name(), arch, len(lines)))
    counts, rec = collections.Counter(), []
    for k, x in enumerate(lines):
        kind = x.split()[0]
        st = "list" if kind in LISTS else status(kind, ev.get(k, []))
        counts[st] += 1
        rec.append(dict(line=x, status=st, events=[" ".join(e) for e in ev.get(k, [])]))
        print("  %-12s %s" % (st, x))
        for w, t in ev.get(k, []):
            if w != "same" or st == "same":
                print("      %s %s" % (w, t))
    for r in rows:
        if any(x.split()[0] in LISTS for x in lines):
            print("  " + r + flow_note(r))
    d = diff_rows(f0.get(fn, []), f1.get(fn, []))
    for x in summary(rec, log):
        print(x)
    print("# %s: %d rows changed by the directives; %d other function(s) changed" % (fn, len(d), sum(
        bool(diff_rows(f0[n], f1.get(n, []))) for n in f0 if n != fn)))
    orig = None
    if a.asm_vs:
        orig = c2force.orig_rows64(a.asm_vs)
        for tag, f in (("unforced", f0), ("forced", f1)):
            e = diff_rows(f.get(fn, []), orig, exact=True)
            print("# %s against the original: %d row(s) differ%s" % (tag, len(e), "" if e else ": MATCH"))
            for x in e[:20] if tag == "forced" else ():
                print("#   " + x)
    ok = not (set(counts) & {"BAD", "refused", "not reached"})
    if a.run:
        r = run_both(a.run, [obj0, obj1], keep, arch)
        same = r[0] == r[1]
        print("# run: %s (exit %s, %d bytes of output)" % ("the forced program does what the unforced one does" if same else
                                                         "THE OUTPUTS DIFFER", r[1][0], len(r[1][1])))
        ok = ok and same
    if a.write_directives:
        with open(a.write_directives, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md, cl 17.00) for %s\n" % os.path.basename(src))
            f.writelines(r["line"] + "\n" for r in rec if r["status"] == "applied")
        print("# directives written to %s" % a.write_directives)
    RESULT.update(func=fn, c2=c2trace.c2build.name(), lines=rec, changed=len(d), keep=keep,
                  equal=None if not a.run else same)
    print(c2force.NOTE)
    return 0 if ok else 1
