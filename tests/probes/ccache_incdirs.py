# ccache.key: an include directory given as a wine path (`/IZ:\dir`, as M&B's builds pass it) is read as the host path
# it names, so a header found through it is part of the key (M&B F36, 2026-12-04: the key held the .cpp alone, and a
# changed header replayed the old compile). Also `-Idir` and `/I dir`.
import tempfile as _tf
import ccache as _cc

_d = _tf.mkdtemp(prefix="ccache_inc_")
os.makedirs(os.path.join(_d, "inc", "sub"))
_src = os.path.join(_d, "a.cpp")
_hdr = os.path.join(_d, "inc", "sub", "h.h")
open(_src, "w").write('#include "sub/h.h"\nint f() { return K; }\n')
open(_hdr, "w").write("#define K 1\n")
_wine = "/IZ:" + os.path.join(_d, "inc").replace("/", "\\")
_keys = lambda: (_cc.key(_src, [_wine, "/O2"]), _cc.key(_src, ["-I" + os.path.join(_d, "inc"), "/O2"]),
                 _cc.key(_src, ["/I", os.path.join(_d, "inc"), "/O2"]))
_k0 = _keys()
open(_hdr, "w").write("#define K 22\n")
_k1 = _keys()
check("ccache.key: a header reached through /IZ:\\.., -I.. or /I .. is in the key (a change to it is a new key)",
      (_cc.host_path("Z:\\a\\b"), [x != y for x, y in zip(_k0, _k1)],
       os.path.join(_d, "inc", "sub", "h.h") in _cc.include_closure(_src, [_cc.host_path(_wine[2:])])),
      ("/a/b", [True, True, True], True))
