"""callees: what every caller in an image says of a function: does it get `this` in ecx, how many bytes does it take.

One call site can mislead a lift (an ecx left over from something else, a cleanup merged with the next call's); all the
sites together do not.  The image's code is swept once, function by function (a corpus's rows say where they are), and for
each call target and each global pointer called through the sites are counted:

  fresh    ecx written between the previous call and this one, and nothing else of the straight line reads it
  used     .. and something else reads it there too (an argument pushed, an address: perhaps a leftover)
  stale    ecx not written since the previous call, with no label or branch in between: whatever it holds is no `this`
  clean    Counter of the N of an `add esp, N` / `pop ecx` right after the call with nothing pending before it (a cdecl
           callee's bytes of arguments)

usage: callees.py CORPUS.jsonl VA..        the counts of those functions
"""
import collections, hashlib, os, pickle, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ECX = re.compile(r"\b(?:ecx|cx|cl|ch)\b")
SETS = ("mov", "lea", "pop", "movzx", "movsx")
BOTH = ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul", "neg", "not", "inc", "dec", "adc", "sbb")


class Site:
    __slots__ = ("fresh", "used", "stale", "clean")

    def __init__(self):
        self.fresh = self.used = self.stale = 0
        self.clean = collections.Counter()


def _ecx(m, ops):
    """(reads ecx, writes ecx)"""
    if not ECX.search(ops):
        if m in ("rep movsd", "rep movsb", "rep stosd", "rep stosb", "repe cmpsb", "repe cmpsd", "repne scasb"):
            return True, True
        return False, False
    a = ops.split(", ", 1)
    dst = bool(re.match(r"(?:ecx|cx|cl|ch)$", a[0]))
    if not dst:
        return True, False
    if m in SETS or m.startswith("set") or m.startswith("cvt"):
        return len(a) > 1 and bool(ECX.search(a[1])), m not in ("setz",) and a[0] == "ecx" or m in SETS
    if m in ("xor", "sub") and ops == "ecx, ecx":
        return False, True
    if m in BOTH:
        return True, True
    return True, False


def sweep(img):
    """{target: Site} over the image's code; a target is a call's immediate, or ('m', address) for `call [address]`"""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.skipdata = True                                 # (jump tables: the sweep finds its feet after one)
    out = collections.defaultdict(Site)
    for va, code in code_sections(img):
        ins = list(md.disasm_lite(code, va))
        labels = {int(o, 16) for _a, _s, m, o in ins if m[0] == "j" and o.startswith("0x")}
        state, readers, pend, known = "entry", 0, 0, True
        #   state: what ecx holds: "entry" / "?" (a join) / "stale" / "set"; readers: reads of it since
        #   pend: bytes pushed and not popped in this straight line; known: pend is exact since the block's start
        for n, (a, _s, m, o) in enumerate(ins):
            if m in ("int3", ".byte"):
                state, readers, pend, known = "entry", 0, 0, False
                continue
            if a in labels:
                state, readers, known = "?", 0, False
            if m == "call":
                key = int(o, 16) if o.startswith("0x") else None
                if key is None:
                    q = re.match(r"dword ptr \[(0x[0-9a-f]+)\]$", o)
                    key = ("m", int(q.group(1), 16)) if q else None
                if key is not None:
                    s = out[key]
                    if state == "stale":
                        s.stale += 1
                    elif state == "set":
                        if readers:
                            s.used += 1
                        else:
                            s.fresh += 1
                    nx = ins[n + 1] if n + 1 < len(ins) and ins[n + 1][0] not in labels else None
                    c = None
                    if nx and nx[2] == "add" and nx[3].startswith("esp, 0x"):
                        c = int(nx[3][5:], 16)
                    elif nx and nx[2] == "add" and re.match(r"esp, \d+$", nx[3]):
                        c = int(nx[3][5:])
                    elif nx and nx[2] == "pop" and nx[3] == "ecx":
                        c = 4
                    if c is not None and known and pend == c:
                        s.clean[c] += 1
                state, readers = "stale", 0
                known = False if key is None else known
                if key is None or c is None:
                    known = False                      # who pops is not known here
                continue
            if m == "push":
                pend += 4
            elif m == "pop":
                pend -= 4
            elif m == "add" and o.startswith("esp, "):
                pend, known = 0, True
            elif m == "sub" and o.startswith("esp, "):
                known = False
            r, w = _ecx(m, o)
            if r:
                readers += 1
            if w:
                state, readers = "set", 0
            if m[0] == "j" or m == "ret":
                if m in ("jmp", "ret"):
                    state = "?"
                pend, known, readers = 0, False, readers
                if state == "stale":
                    state = "stale"                    # a branch not taken: still the same straight line
    return dict(out)


def code_sections(img):
    pe = img.pe
    base = pe.OPTIONAL_HEADER.ImageBase
    return [(base + s.VirtualAddress, bytes(s.get_data())[:s.Misc_VirtualSize]) for s in pe.sections
            if s.Characteristics & 0x20000000]


def table(img):
    """The sweep of an image, cached in work/corpus/ (or only in memory where that cannot be written):
    {target: (fresh, used, stale, {bytes: sites})}"""
    got = getattr(img, "_callees", None)
    if got is not None:
        return got
    if getattr(img, "pe", None) is None:
        return {}
    h = hashlib.md5(open(os.path.abspath(__file__), "rb").read() + hashlib.md5(img.data).digest()).hexdigest()[:12]
    d = os.path.join(os.path.dirname(HERE), "work", "corpus")
    p = os.path.join(d, "callees.%s.pickle" % h)
    try:
        got = pickle.load(open(p, "rb"))
    except Exception:
        got = {k: (s.fresh, s.used, s.stale, dict(s.clean)) for k, s in sweep(img).items()}
        try:
            tmp = p + ".%d" % os.getpid()
            with open(tmp, "wb") as f:
                pickle.dump(got, f)
            os.replace(tmp, p)
        except OSError:
            pass
    img._callees = got
    return got


_POPS = None
CRT_DLL = re.compile(r"(?i)msvcr(?:t|\d+)d?\.dll$")
CDECL = re.compile(r"\?.*@@Y[AB]")                    # (`?f@@YAXH@Z`, a free __cdecl function)


def api_pops():
    """{name: bytes} of the __stdcall functions in the SDK's import libraries (`__imp__recvfrom@24`)"""
    global _POPS
    if _POPS is None:
        import glob
        _POPS = {}
        for p in glob.glob(os.path.join(os.path.dirname(HERE), "work", "toolchain", "vs2005", "SDK", "Lib", "*.[Ll]ib")):
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            for n, k in re.findall(rb"__imp__(\w+)@(\d+)\0", data):
                _POPS.setdefault(n.decode(), int(k))
    return _POPS


def import_name(img, addr):
    """The name of the function whose import slot is at addr, or None"""
    import crtfp
    return crtfp.imports(img).get(addr)


# the C runtime's functions by the dwords of arguments their declarations have (a double or __int64 is two); functions
# with `...` and those that take their arguments elsewhere (_CIsin) are not here
_CRT = {0: "abort _errno __iob_func _purecall rand tmpfile __doserrno _cexit _getch _getdrive",
        1: "tolower toupper isupper isalnum isalpha isdigit isspace isxdigit isprint islower ispunct iscntrl isgraph towupper "
           "towlower _strlwr _strupr _wcslwr _wcsupr atoi atol _wtol _wtoi atof exit _exit _time32 _time64 _mktime64 _mktime32 "
           "_localtime64 _localtime32 _gmtime64 _gmtime32 fclose fflush ftell feof ferror getenv strlen wcslen free malloc "
           "_aligned_free abs labs _strdup _wcsdup _lock _unlock _onexit _setmbcp srand rewind getc fgetc remove _unlink",
        2: "strcmp strcpy strcat strchr strrchr strstr strpbrk strspn strcspn wcscmp wcscpy wcscat wcschr wcsrchr wcsstr wcspbrk "
           "wcsspn wcscspn _stricmp _wcsicmp iswctype signal setlocale realloc calloc fopen _wfopen fputs fputc putc rename "
           "_aligned_malloc floor ceil _isnan _finite fabs sqrt sin cos tan exp log log10 strtod wcstod longjmp _stat64i32 _wstat64i32 "
           "_getcwd _wgetcwd _controlfp _control87",
        3: "memset memcpy memmove memcmp memchr strncpy strncat strncmp wcsncpy wcsncat wcsncmp _strnicmp _wcsnicmp strtol strtoul "
           "wcstol wcstoul _strtoi64 _strtoui64 _ltoa _ultoa _itoa _ltow _ultow _itow fgets fseek modf ldexp frexp vsprintf vfprintf "
           "_searchenv _wsearchenv _spawnv _wspawnv _wgetdcwd _controlfp_s _aligned_realloc",
        4: "fread fwrite qsort strftime wcsftime _vsnprintf _vsnwprintf pow fmod atan2 setvbuf",
        5: "bsearch _fcvt _ecvt _invoke_watson", 6: "_beginthreadex"}
CRT_ARGS = {x: n for n, t in _CRT.items() for x in t.split()}


def crt_args(img, addr):
    """The dwords of stack arguments the C runtime's function whose import slot is at addr is declared with, or None"""
    import crtfp
    n = import_name(img, addr)
    return CRT_ARGS.get(n) if n and CRT_DLL.match(crtfp.import_dll(img, addr)) else None


def import_pop(img, addr):
    """The bytes the imported function whose slot is at addr pops, or None"""
    n = import_name(img, addr)
    if not n:
        return None
    if n == "_CxxThrowException":
        return 8                                       # (the runtime's one __stdcall function code calls)
    if n in api_pops():
        return api_pops()[n]
    import crtfp
    if CRT_DLL.match(crtfp.import_dll(img, addr)) and n[0] != "?" or CDECL.match(n) or n in ("wsprintfA", "wsprintfW"):
        return 0                                       # the C runtime's own functions, a C++ name that says __cdecl, `...`
    return None


def this_vote(img, key):
    """Is the target (an address, or ('m', address)) called with `this` in ecx? True: every site sets ecx for it; False:
    sites leave whatever is there; None: cannot tell."""
    s = table(img).get(key)
    if not s:
        return None
    fresh, used, stale, _c = s
    if stale + used > 2 * fresh and stale:
        return False
    if fresh > 2 * used and not stale:
        return True
    return None


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    os.environ.setdefault("C2_BUILD", "15.00.30729.1")
    import corpus, w8_emit
    co = corpus.Corpus(sys.argv[1])
    t = table(w8_emit.Image(co.head["image"]))
    print(len(t), "targets")
    for v in sys.argv[2:]:
        print(v, t.get(int(v, 16)) or t.get(("m", int(v, 16))))
