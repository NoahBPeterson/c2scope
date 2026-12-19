"""lfeed.py VA..: lifted IL fed into c2's back end (tools/c2feed.py), skeleton = the lifted C++; scored as lbench does."""
import sys, os, json, re, tempfile
os.environ.setdefault('MSVC_REMOTE', '0'); os.environ.setdefault('C2_BUILD', '15.00')
os.environ.setdefault('L2C_THUNKS', '0')     # the skeleton must be the plain function (a thunk unit has none to feed)
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), 'work/ilcheck', 'work/liftplan']
import corpus as cm, w8_emit, lift2il, il2c_lift, lbench, c2feed, il2fil
C = cm.Corpus(os.environ.get('CORPUS', 'work/corpus/spore_hand.jsonl'))
ROWS = {r['va']: r for r in C.rows}
EIMG = w8_emit.Image(C.head['image'])
IMG = C.image()
OPS = il2fil.opnames('15.00')


def _constval(va, ty):
    import struct
    try:
        b = bytes(IMG.bytes_at(va, 8))
    except Exception:
        return None
    return struct.unpack('<f', b[:4])[0] if (ty & 0xfff) == 4 else struct.unpack('<d', b)[0]


il2fil.CONSTVAL = _constval
W = os.environ.get('LFEED_DIR', '/tmp/lfeed')


def prep(va):
    r = ROWS[va]; v = int(va, 16); m = cm.unpack(r['mask']); w8_emit.MASKS = {v: m}
    lf, il = lift2il.run_checked(EIMG, v, r['size'], m)
    text, _lf = il2c_lift.unit(EIMG, v, r['size'], m, flags=r['flags'])
    d = os.path.join(W, va); os.makedirs(d, exist_ok=True)
    src = os.path.join(d, 'u.cpp'); open(src, 'w').write(text + '\n')
    return r, lf, il, src, d


def name_of(fils, va):
    c = [n for n in fils if ('FUN_' + va).lower() in n.lower()]
    return c[0] if len(c) == 1 else None


def run(va, verbose=False):
    r, lf, il, src, d = prep(va)
    cl = r['flags'].split()
    at = os.environ.get('LFEED_AT', 'lower')          # lower | itf (before the global optimizer)
    if at == 'itf':
        os.environ['C2FEED_AT'] = '?ItfBuildInterference@@YIXPAUtagFUNC@@@Z'
    try:
        fils, asm = c2feed.dump(src, cl, '*', os.path.join(d, 'dump'))
    except SystemExit:                                 # the lifted C++ does not compile: no skeleton
        return dict(va=va, cpp='NOCOMPILE', fed='NO-SKELETON: the lifted C++ does not compile')
    n = name_of(fils, va)
    res = dict(va=va)
    res['cpp'] = lbench.score(os.path.join(d, 'dump', 'u.obj'), r, IMG).get('status')
    if n is None or c2feed.unsupported(fils[n]):
        res['fed'] = 'NO-SKELETON'; return res
    import ilraise
    mode = os.environ.get('LFEED_IL', 'machine')     # raw | machine | writer (ilraise's writer steps)
    if mode == 'writer':
        w = ilraise.for_writer(il, lf)
        il = w if w is not None else ilraise.machine(il, lf)
    elif mode == 'machine':
        il = ilraise.machine(il, lf)
    open(os.path.join(d, 'lifted.il'), 'w').write('\n'.join(il) + '\n')
    fn = [p for p in (il2fil.parse_line(l) for l in il) if p]
    sk = il2fil.Skel(fils[n])
    try:
        gen, _c = il2fil.convert(il2fil.lifted_prepass(fn, sk, at == 'itf'), sk, '15.00', OPS, labels='none',
                                 early=at == 'itf')
    except Exception as e:
        res['fed'] = 'CONVERT: %s' % e; return res
    open(os.path.join(d, 'fed.fil'), 'w').write('\n'.join(gen) + '\n')
    rc, asm1, notes, out = c2feed.feed(src, cl, {n: gen}, ['ext'], os.path.join(d, 'feed'))
    nt = notes.get(n, [])
    if not any(x.startswith('fed ') for x in nt):
        res['fed'] = 'NOT FED: %s' % '; '.join(nt or ['crash?']); return res
    ob = os.path.join(d, 'feed', 'u.obj')
    if not os.path.exists(ob) or not os.path.getsize(ob):
        log = open(os.path.join(d, 'feed', 'c2trace.log')).read() if os.path.exists(os.path.join(d, 'feed', 'c2trace.log')) else ''
        m = re.search(r'exception \w+ at (\w+)', log); b = re.search(r'base (\w+)', log)
        res['fed'] = 'CRASH'
        if m and b:
            res['at'] = '%x' % (int(m.group(1), 16) - int(b.group(1), 16) + 0x51030000)
        return res
    sc = lbench.score(ob, r, IMG)
    res.update(fed=sc.get('status'), cls=sc.get('cls'), bdiff=sc.get('bdiff'), ins=sc.get('ins'))
    if verbose:
        print(c2feed.listings(asm1).get(n, '(no listing)'))
    return res


if __name__ == '__main__':
    if len(sys.argv) > 2 and sys.argv[1] == '-j':      # -j N VA..: N at a time, one process each
        import subprocess
        from concurrent.futures import ThreadPoolExecutor
        def one(v):
            # its own process group: a timeout kills the compiler it started too (else cl.exe runs on, orphaned)
            pr = subprocess.Popen([sys.executable, __file__, v], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, start_new_session=True)
            try:
                so, _ = pr.communicate(timeout=int(os.environ.get("LFEED_TIMEOUT", "900")))
            except subprocess.TimeoutExpired:
                import signal
                try:
                    os.killpg(pr.pid, signal.SIGKILL)
                except OSError:
                    pass
                pr.communicate()
                return '{"va": "%s", "fed": "TIMEOUT"}' % v
            return ([l for l in so.strip().splitlines() if l.startswith('{')] or
                    ['{"va": "%s", "fed": "NO OUTPUT"}' % v])[-1]
        from concurrent.futures import as_completed
        with ThreadPoolExecutor(int(sys.argv[2])) as ex:
            for fu in as_completed([ex.submit(one, v) for v in sys.argv[3:]]):
                print(fu.result(), flush=True)
        subprocess.run(['pkill', '-f', 'c2-15.00.30729.1-trace/VC/Bin/cl.exe'])   # a timed-out compile's leftovers
        sys.exit(0)
    for va in sys.argv[1:]:
        if va == '-v':
            continue
        try:
            print(json.dumps(run(va, '-v' in sys.argv)), flush=True)
        except Exception as e:
            print(json.dumps(dict(va=va, fed='ERROR %s' % repr(e)[:200])), flush=True)
