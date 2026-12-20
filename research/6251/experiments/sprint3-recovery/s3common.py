#!/usr/bin/env python3
"""Shared plumbing for Sprint 3 recovery: stock Xbox 360 cl (14.00.6251) compiles, word compare against the GTA IV
TU8 image (x360check.compare, the same compare realize_ppc and Sprint 2 used) and the project's tools/match.py.

Use a dedicated local workspace and compiler copy.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
C2SCOPE = HERE / "c2scope"
LSC4_ROOT = Path(os.environ["LSC4_ROOT"]).resolve()
IMAGE_PATH = LSC4_ROOT / "game-files/image.bin"
EXPECTED_IMAGE_SHA256 = "F2EC1B4B1FEB561B1EA2962C77801094DC28FB70774406813AB83A4914B5E8A5"
INVENTORY_PATH = LSC4_ROOT / "c2-research/inventory.json"
VC_DIR = C2SCOPE / "work/toolchain/c2-14.00.6251-xbox360/VC"
INC_XBOX = VC_DIR / "INCLUDE/xbox"
CL_EXE = VC_DIR / "Bin/cl.exe"
CACHE = HERE / "cache"

os.environ["C2_BUILD"] = "6251"
os.environ["C2TRACE_REMOTE"] = "0"
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
os.environ["INCLUDE"] = str(INC_XBOX)
os.environ["XBOX_CL"] = str(CL_EXE)

sys.path.insert(0, str(C2SCOPE / "tools"))
sys.path.insert(0, str(LSC4_ROOT / "repos/large-steal-car-4-cpp/tools"))
import x360check  # noqa: E402
import match  # noqa: E402

_IMG = None


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest().upper()


def image():
    """(base, mem, raw bytes) of the TU8 image, SHA-checked once."""
    global _IMG
    if _IMG is None:
        raw = IMAGE_PATH.read_bytes()
        assert sha256_bytes(raw) == EXPECTED_IMAGE_SHA256, "unexpected image"
        base, mem = x360check.image(str(IMAGE_PATH))
        _IMG = (base, mem, raw)
    return _IMG


def compile_text(text: str, flag: str, name: str = "v", listing: bool = False, includes=()):
    """Stock compile of `text` (one translation unit).  Returns dict(rc, out, obj, asm) with obj/asm paths inside a
    content-addressed cache folder (text + flag + listing).  The compiler sees the file under a fixed name so the
    object does not depend on the cache path."""
    kt = "%s\0%s\0%d" % (text, flag, listing)
    if includes:                  # extra /I dirs; pre-crash cache keys are unchanged when none is given
        kt += "\0" + "\0".join(str(i) for i in includes)
    key = sha256_bytes(kt.encode("utf-8", "replace"))[:24]
    d = CACHE / key[:2] / key
    meta = d / "meta.json"
    if meta.exists():
        m = json.loads(meta.read_text())
        m["cached"] = True
        return m
    tmp = Path(tempfile.mkdtemp(prefix="s3c_", dir=str(CACHE.parent / "tmp") if (CACHE.parent / "tmp").exists() else None))
    try:
        src = tmp / (name + ".cpp")
        src.write_text(text, encoding="utf-8")
        obj = tmp / (name + ".obj")
        cmd = [str(CL_EXE), "/nologo", "/c", flag, "/I%s" % INC_XBOX] + ["/I%s" % i for i in includes] + ["/Fo%s" % obj]
        if listing:
            cmd += ["/FAcs", "/Fa%s" % (tmp / (name + ".asm"))]
        cmd.append(str(src))
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", cwd=str(tmp))
        d.mkdir(parents=True, exist_ok=True)
        m = {"rc": r.returncode, "out": (r.stdout + r.stderr)[-2000:], "obj": None, "asm": None}
        if r.returncode == 0 and obj.exists():
            shutil.copy(obj, d / "v.obj")
            m["obj"] = str(d / "v.obj")
            if listing and (tmp / (name + ".asm")).exists():
                shutil.copy(tmp / (name + ".asm"), d / "v.asm")
                m["asm"] = str(d / "v.asm")
        meta.write_text(json.dumps(m))
        m["cached"] = False
        return m
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def func_words(obj: str, va: int, sym: str):
    """(code, rel) of the function in a compiled object, as the Sprint 2 harness read it."""
    try:
        _nm, code, rel = x360check.Obj(obj).function(va, sym)
    except (Exception, SystemExit):
        _nm, code, rel = x360check.Obj(obj).function(va, None)
    return code, rel


def score_obj(obj: str, va: int, size: int, sym: str):
    """-> (diff list, code hash).  The diff list is x360check.compare's: one entry per differing word."""
    base, mem, _raw = image()
    orig = bytes(mem[va - base: va - base + size])
    code, rel = func_words(obj, va, sym)
    code = code[: max(size, len(code.rstrip(b"\0")))]
    diffs = x360check.compare(code, rel, orig, va)
    h = sha256_bytes(code + json.dumps(sorted((k, str(v)) for k, v in rel.items())).encode())[:16]
    return diffs, h


def evaluate(text: str, flag: str, va: int, size: int, sym: str, listing: bool = False, includes=()):
    """Compile + score.  -> dict(compiled, diffs (count), diff_list, hash, asm, error)."""
    c = compile_text(text, flag, listing=listing, includes=includes)
    if c["rc"] != 0 or not c["obj"]:
        return {"compiled": False, "diffs": None, "diff_list": None, "hash": None, "asm": None,
                "error": c["out"][-400:], "cached": c.get("cached")}
    try:
        dl, h = score_obj(c["obj"], va, size, sym)
    except (Exception, SystemExit) as exc:
        return {"compiled": True, "diffs": None, "diff_list": None, "hash": None, "asm": c.get("asm"),
                "error": "no function: %s" % exc, "cached": c.get("cached")}
    return {"compiled": True, "diffs": len(dl), "diff_list": dl, "hash": h, "asm": c.get("asm"), "error": None,
            "cached": c.get("cached")}


def match_py(src_path: str, sym: str, va: int, flag: str):
    """The project's own verdict: tools/match.py's check() (refusal rules included).  -> dict(exact, summary)."""
    _b, _m, raw = image()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            ok = match.check(raw, str(src_path), sym, va, [flag], False)
    except (Exception, SystemExit) as exc:
        return {"exact": False, "summary": "error: %s" % exc, "equal": None, "total": None}
    log = buf.getvalue()
    m = re.search(r"(\d+)/(\d+) equal, mine (\d+), theirs (\d+)", log)
    last = log.strip().splitlines()[-1] if log.strip() else ""
    return {"exact": bool(ok), "summary": last[:300],
            "equal": int(m.group(1)) if m else None, "total": int(m.group(2)) if m else None,
            "refused": "REFUSED" in log}


def asm_offset_lines(asm_path: str, sym: str):
    """{word offset: source line} from a /FAs listing (the `; N :` markers) for function sym."""
    if not asm_path or not os.path.exists(asm_path):
        return {}
    txt = open(asm_path, errors="replace").read()
    m = re.search(r"^(\S*%s\S*)\s+PROC\b(.*?)^\1\s+ENDP" % re.escape(sym), txt, re.M | re.S)
    if not m:
        return {}
    out, cur = {}, None
    for ln in m.group(2).splitlines():
        lm = re.match(r";\s*(\d+)\s*:", ln)
        if lm:
            cur = int(lm.group(1))
            continue
        om = re.match(r"\s+([0-9a-fA-F]{5,8})\t", ln)
        if om and cur is not None:
            out[int(om.group(1), 16)] = cur
    return out


def inventory():
    return {r["address"]: r for r in json.loads(INVENTORY_PATH.read_text())["results"]}
