#!/usr/bin/env python3
"""Reproducible benchmark harness for tools/realize_ppc.py (publish df9a955)
against 22 curated local LSC4 GTA IV TU8 near-match examples.

All outputs are written inside c2-research/sprint-realize/.
Reads game-files/image.bin and c2-research metadata read-only.
Never modifies other repositories or game sources. Remote tracing is disabled.
"""
import argparse
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

SPRINT = Path(__file__).resolve().parent
C2SCOPE = SPRINT / "c2scope"
CASES_DIR = SPRINT / "cases"
OUT_DIR = SPRINT / "out"
LOG_DIR = SPRINT / "logs"

LSC4_ROOT = Path(os.environ["LSC4_ROOT"]).resolve()
IMAGE_PATH = LSC4_ROOT / "game-files/image.bin"
EXPECTED_IMAGE_SHA256 = "F2EC1B4B1FEB561B1EA2962C77801094DC28FB70774406813AB83A4914B5E8A5"
INVENTORY_PATH = LSC4_ROOT / "c2-research/inventory.json"
ATTR_PATH = LSC4_ROOT / "c2-research/register-choice/attribution-register.json"
SAMPLE_TOOLS = LSC4_ROOT / "repos/c2scope/work/sample/tools"
SAMPLE_SRC = LSC4_ROOT / "repos/c2scope/work/sample/src"
VC_DIR = C2SCOPE / "work/toolchain/c2-14.00.6251-xbox360/VC"
INC_XBOX = VC_DIR / "INCLUDE/xbox"
CL_EXE = VC_DIR / "Bin/cl.exe"
UV_PROJECT = LSC4_ROOT / "repos/c2scope"

# Curated 22-case stratified benchmark suite
BENCHMARK_CASES = [
    # Reference fixtures (3)
    ("828E9068", "reference"),  # upstream docs/c2/realize.md cited case
    ("82606478", "reference"),  # LSC4 REPORT.md register fixture
    ("826CFF20", "reference"),  # LSC4 REPORT.md register fixture
    # Int-only, tie lost on register order (9)
    ("82431500", "int_tie"),
    ("8282D2B8", "int_tie"),
    ("829106C0", "int_tie"),
    ("82431E50", "int_tie"),
    ("82491A98", "int_tie"),
    ("82279DF8", "int_tie"),
    ("82474EA8", "int_tie"),
    ("829BAEE8", "int_tie"),
    ("82259A00", "int_tie"),
    # Int-only, wanted register not available (2)
    ("8282E988", "int_unavail"),
    ("82729B88", "int_unavail"),
    # Int-only, one web needs two registers, smallest diffs (4)
    ("829332C8", "int_tworegs"),
    ("82443D40", "int_tworegs"),
    ("829B16D8", "int_tworegs"),
    ("821BBA28", "int_tworegs"),
    # Boundary cases (4)
    ("8288E140", "boundary_fp_only"),
    ("8250FFC8", "boundary_mixed_int_fp"),
    ("82834DD8", "boundary_int_plus_other"),
    ("8267A420", "boundary_order_plus_regs"),
]

# Configure environment for stock verification
os.environ["C2_BUILD"] = "6251"
os.environ["C2TRACE_REMOTE"] = "0"
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
os.environ["PYTHONIOENCODING"] = "utf-8"
os.environ["INCLUDE"] = os.pathsep.join([str(INC_XBOX), str(SAMPLE_SRC)])
os.environ["XBOX_CL"] = str(CL_EXE)

sys.path.insert(0, str(C2SCOPE / "tools"))
sys.path.insert(0, str(SAMPLE_TOOLS))
import x360check  # noqa: E402
import match  # noqa: E402


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def stock_compile(src: Path, flag: str, obj: Path) -> tuple[int, str]:
    cmd = [
        str(CL_EXE),
        "/nologo",
        "/c",
        flag,
        f"/I{INC_XBOX}",
        f"/Fo{obj}",
        str(src),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def verify_x360(
    img_base: int,
    img_mem: bytes,
    va: int,
    size_bytes: int,
    sym: str,
    src: Path,
    flag: str,
    func_hint: str,
) -> dict:
    orig = bytes(img_mem[va - img_base : va - img_base + size_bytes])
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "v.obj"
        rc, cout = stock_compile(src, flag, obj)
        if rc != 0 or not obj.exists():
            return {
                "compiled": False,
                "rc": rc,
                "error": cout[-400:],
                "diffs": None,
                "equal": None,
                "total": size_bytes // 4,
                "exact": False,
            }
        try:
            nm, code, rel = x360check.Obj(str(obj)).function(va, func_hint or sym)
        except (Exception, SystemExit) as exc:
            try:
                nm, code, rel = x360check.Obj(str(obj)).function(va, None)
            except (Exception, SystemExit) as exc2:
                return {
                    "compiled": True,
                    "rc": 0,
                    "error": f"obj.function failed: {exc} / {exc2}",
                    "diffs": None,
                    "equal": None,
                    "total": size_bytes // 4,
                    "exact": False,
                }
        code = code[: max(size_bytes, len(code.rstrip(b"\0")))]
        diffs = x360check.compare(code, rel, orig, va)
        bad_offs = {d[0] for d in diffs}
        n_words = size_bytes // 4
        same = sum(1 for o in range(0, min(len(code), size_bytes), 4) if o not in bad_offs)
        return {
            "compiled": True,
            "rc": 0,
            "obj_sym": nm,
            "diffs": len(diffs),
            "equal": same,
            "total": n_words,
            "exact": len(diffs) == 0,
        }


def verify_match_py(img_bytes: bytes, src: Path, sym: str, va: int, flag: str) -> dict:
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            exact = match.check(img_bytes, str(src), sym, va, [flag], False)
    except (Exception, SystemExit) as exc:
        return {"ok": False, "exact": False, "error": str(exc), "equal": None, "total": None, "diffs": None}
    log = buf.getvalue()
    m = re.search(r"(\d+)/(\d+) equal, mine (\d+), theirs (\d+)", log)
    if m:
        eq, tot, mine, theirs = map(int, m.groups())
        return {
            "ok": True,
            "exact": bool(exact),
            "equal": eq,
            "total": tot,
            "mine": mine,
            "theirs": theirs,
            "diffs": max(mine, theirs) - eq,
            "refused": None,
        }
    why = log.strip().splitlines()[-1] if log.strip() else "no summary"
    refused = "refused" in log.lower() or "forbidden" in log.lower() or "rule" in log.lower()
    return {
        "ok": False,
        "exact": False,
        "equal": None,
        "total": None,
        "diffs": None,
        "refused": refused,
        "note": why[:240],
    }


def detect_variant_flags(base_text: str, var_text: str) -> list[str]:
    flags = []
    # Strip injected prelude from var_text when checking new uses
    body_lines = [
        ln for ln in var_text.splitlines()
        if not ln.startswith(("template<class HsT>", "template<class RzT>", "extern int rz_ext("))
    ]
    body = "\n".join(body_lines)
    if re.search(r"\bauto\s+rz_\w+\s*=", body):
        flags.append("cpp11_auto")
    if re.search(r"\b([A-Za-z_]\w*)\s*;\s*if\s*\(\s*\(int\)\s*\1\s*&\s*1\s*\)\s*\{\s*\1\s*=", body):
        flags.append("uninit_read_ub")
    if "goto rz_exit;" in body and "goto rz_exit;" not in base_text:
        flags.append("goto_singleexit")
    if re.search(r"\b(hs_cp|hs_id|hs_bind|hs_nop|hs_nopr)\s*\(", body) and not re.search(r"\b(hs_cp|hs_id|hs_bind)\s*\(", base_text):
        flags.append("helper_wrap")
    if re.search(r"\brz_keep\s*\(", body) and "rz_keep(" not in base_text:
        flags.append("rz_keep_store")
    if "rz_sub<" in body and "rz_sub<" not in base_text:
        flags.append("rz_sub")
    return flags


def parse_realize_stdout(stdout: str, stderr: str) -> dict:
    info = {
        "base_line": None,
        "wanted_line": None,
        "wanted_dict": {},
        "float_wants": [],
        "num_answers_read": None,
        "num_answers_tried": None,
        "num_compiles": None,
        "verdict_line": None,
        "found": False,
        "variants_reported": {},
        "unmapped_answers": [],
        "error_tail": None,
    }
    for ln in stdout.splitlines():
        if ln.startswith("# base:"):
            info["base_line"] = ln
        elif ln.startswith("# wanted:"):
            info["wanted_line"] = ln
            part = ln.replace("# wanted:", "").split("(")[0].strip()
            if part and part != "-":
                for tok in part.split():
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        info["wanted_dict"][k] = v
        elif ln.startswith("# float register wanted:"):
            info["float_wants"].append(ln)
        elif "answers read" in ln:
            m = re.search(r"(\d+) answers read", ln)
            if m:
                info["num_answers_read"] = int(m.group(1))
        elif ln.startswith("FOUND "):
            info["found"] = True
            info["verdict_line"] = ln
        elif ln.startswith("NOT FOUND "):
            info["found"] = False
            info["verdict_line"] = ln
            m = re.search(r"NOT FOUND in (\d+) answers, (\d+) compiles", ln)
            if m:
                info["num_answers_tried"] = int(m.group(1))
                info["num_compiles"] = int(m.group(2))
        elif "have no code-neutral construct" in ln:
            info["unmapped_answers"].append(ln)

    # Parse variant rows -> map relative filename to construct/verdict/scores
    lines = stdout.splitlines()
    last_row = None
    for ln in lines:
        m = re.match(r"^\s+(exact|yes|no|-)\s+(\S+)\s+code\s+(\d+)\s+bag\s+(\d+)\s+regs\s+(\d+).*?wanted registers:\s*(YES|yes|no|-)(?:.*?rdiff\s+(\d+)\s+bdiff\s+(\d+)(?:\s+\(regdiff\s+(\d+)\))?)?", ln)
        if m:
            last_row = {
                "verdict": m.group(1),
                "construct": m.group(2),
                "code": int(m.group(3)),
                "bag": int(m.group(4)),
                "regs": int(m.group(5)),
                "wanted_ok": m.group(6),
                "rdiff": int(m.group(7)) if m.group(7) is not None else None,
                "bdiff": int(m.group(8)) if m.group(8) is not None else None,
                "regdiff": int(m.group(9)) if m.group(9) is not None else None,
            }
        elif last_row is not None and ln.strip().endswith(".cpp"):
            p = Path(ln.strip())
            info["variants_reported"][p.name] = last_row
            last_row = None

    if stderr.strip():
        non_warn = [
            ln for ln in stderr.splitlines()
            if "'scratch' events are not ported" not in ln
        ]
        if non_warn:
            info["error_tail"] = "\n".join(non_warn[-15:])
    return info


def classify_failure(case: dict) -> list[str]:
    causes = []
    p = case["parsed"]
    rc = case["realize_rc"]
    if case.get("timed_out"):
        return ["timeout"]
    if rc != 0 and not p["variants_reported"] and not p["verdict_line"]:
        err = (p.get("error_tail") or "").lower()
        if "no integer register to realise" in err:
            return ["fp_only_want_unsupported"]
        if "no register differs" in err:
            return ["auto_no_register_diff_detected"]
        if "nothing found" in err:
            return ["rasim_no_answer"]
        return [f"realize_error_rc_{rc}"]
    if p["float_wants"] and not p["wanted_dict"]:
        causes.append("fp_only_want_unsupported")
    elif p["float_wants"]:
        causes.append("partial_fp_want_ignored")
    if p.get("num_answers_read") == 0:
        causes.append("rasim_no_answer")
    if case["variants_total"] == 0 and "fp_only_want_unsupported" not in causes:
        causes.append("no_variants_generated")
    # Compare wanted_from_image vs attribution-register ground truth
    gt_want = case.get("attr_want") or {}
    auto_want = p.get("wanted_dict") or {}
    if auto_want and gt_want:
        gt_int = {k: vs for k, vs in gt_want.items() if all(v.startswith("r") for v in vs)}
        if set(auto_want.keys()) != set(gt_int.keys()):
            causes.append("auto_want_set_differs_from_il_attr")
        else:
            for k, r in auto_want.items():
                if r not in gt_int.get(k, []):
                    causes.append("auto_want_reg_mismatch")
                    break
    first_why = case.get("attr_first_why") or ""
    if "two registers" in first_why:
        causes.append("one_web_needs_two_regs")
    elif "not available" in first_why:
        causes.append("wanted_reg_not_available")
    elif "tie lost" in first_why:
        causes.append("tie_lost_on_reg_order")
    if case["category"] == "order + registers":
        causes.append("non_register_category_order_plus_regs")
    # Variant-level diagnostics
    vs = case["variants"]
    if vs:
        if any("uninit_read_ub" in v["flags"] and v.get("x360_diffs", 9999) != case["baseline_x360"]["diffs"] for v in vs):
            causes.append("eqif_uninit_ub_generated")
        if any(v["construct"] == "eqif" and v.get("x360_diffs", 0) > case["baseline_x360"]["diffs"] for v in vs):
            causes.append("eqif_unmerged_or_regressed_on_6251")
        if any("cpp11_auto" in v["flags"] for v in vs):
            causes.append("condsplit_emits_cpp11_auto")
        if all(v["verdict"] != "exact" for v in vs if v["verdict"]):
            causes.append("no_exact_realization")
    if p.get("num_answers_read") and p.get("num_answers_tried") and p["num_answers_read"] > p["num_answers_tried"]:
        causes.append("answers_capped_by_max_answers")
    if not causes:
        causes.append("no_improving_construct_found")
    return causes


def run_case(
    addr: str,
    group: str,
    inv_row: dict,
    attr_row: dict | None,
    img_base: int,
    img_mem: bytes,
    img_bytes: bytes,
    max_answers: int,
    max_compiles: int,
    jobs: int,
    timeout_s: int,
    skip_existing: bool,
) -> dict:
    src = CASES_DIR / f"{addr}.cpp"
    flag = inv_row["flag"]
    sym = inv_row["symbol"]
    va = int(addr, 16)
    size_bytes = inv_row["original"] * 4
    func_hint = sym.split("@@")[0].lstrip("?") if "@@" in sym else sym
    case_out = OUT_DIR / addr
    log_file = LOG_DIR / f"{addr}.stdout.txt"
    err_file = LOG_DIR / f"{addr}.stderr.txt"

    base_text = src.read_text(errors="replace")
    base_x360 = verify_x360(img_base, img_mem, va, size_bytes, sym, src, flag, func_hint)
    base_match = verify_match_py(img_bytes, src, sym, va, flag)

    t0 = time.time()
    timed_out = False
    if skip_existing and log_file.exists() and err_file.exists() and case_out.exists():
        stdout = log_file.read_text(errors="replace")
        stderr = err_file.read_text(errors="replace")
        rc = 0
        elapsed = 0.0
    else:
        if case_out.exists():
            raise FileExistsError(f"Use a fresh output directory: {case_out}")
        case_out.mkdir(parents=True, exist_ok=True)
        cmd = [
            "uv", "run", "--project", str(UV_PROJECT), "--no-sync", "python",
            str(C2SCOPE / "tools/realize_ppc.py"),
            "--c2", "6251",
            "--from-rasim", "auto",
            str(src),
            "--func", func_hint,
            "--image", str(IMAGE_PATH),
            "--va", addr,
            "--size", str(size_bytes),
            "--max-answers", str(max_answers),
            "--max-compiles", str(max_compiles),
            "--jobs", str(jobs),
            "--keep", str(case_out),
            "--", flag, f"/I{INC_XBOX}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(C2SCOPE),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_s,
            )
            rc = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = -1
            stdout = (exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
            stderr = (exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + f"\nTIMEOUT after {timeout_s}s\n"
        elapsed = round(time.time() - t0, 2)
        log_file.write_text(stdout, encoding="utf-8")
        err_file.write_text(stderr, encoding="utf-8")

    parsed = parse_realize_stdout(stdout, stderr)

    # Independently verify every generated variant .cpp (excluding base.cpp)
    variant_files = sorted(
        p for p in case_out.rglob("*.cpp")
        if p.name != "base.cpp"
    )
    variants = []
    exact_cnt = improved_cnt = unchanged_cnt = regressed_cnt = fail_cnt = 0
    best_var = None
    best_clean_var = None
    base_d = base_x360["diffs"]

    for vf in variant_files:
        vtext = vf.read_text(errors="replace")
        vflags = detect_variant_flags(base_text, vtext)
        rep = parsed["variants_reported"].get(vf.name, {})
        vx = verify_x360(img_base, img_mem, va, size_bytes, sym, vf, flag, func_hint)
        vm = verify_match_py(img_bytes, vf, sym, va, flag)
        vd = vx["diffs"]
        if not vx["compiled"] or vd is None:
            status = "compile_fail"
            fail_cnt += 1
        elif vd == 0:
            status = "exact"
            exact_cnt += 1
        elif base_d is not None and vd < base_d:
            status = "improved"
            improved_cnt += 1
        elif base_d is not None and vd == base_d:
            status = "unchanged"
            unchanged_cnt += 1
        else:
            status = "regressed"
            regressed_cnt += 1

        entry = {
            "file": str(vf.relative_to(SPRINT)),
            "name": vf.name,
            "construct": rep.get("construct"),
            "verdict": rep.get("verdict"),
            "reported_bdiff": rep.get("bdiff"),
            "reported_code": rep.get("code"),
            "reported_bag": rep.get("bag"),
            "reported_wanted": rep.get("wanted_ok"),
            "x360_compiled": vx["compiled"],
            "x360_diffs": vd,
            "x360_equal": vx["equal"],
            "x360_total": vx["total"],
            "x360_exact": vx["exact"],
            "match_ok": vm["ok"],
            "match_equal": vm.get("equal"),
            "match_total": vm.get("total"),
            "match_diffs": vm.get("diffs"),
            "match_exact": vm["exact"],
            "match_refused": vm.get("refused"),
            "status": status,
            "flags": vflags,
        }
        variants.append(entry)
        if vd is not None:
            if best_var is None or vd < best_var["x360_diffs"]:
                best_var = entry
            if not any(f in vflags for f in ("uninit_read_ub", "cpp11_auto")):
                if best_clean_var is None or vd < best_clean_var["x360_diffs"]:
                    best_clean_var = entry

    if exact_cnt > 0:
        outcome = "exact"
    elif improved_cnt > 0:
        outcome = "improved"
    elif base_d is not None and best_var is not None and best_var["x360_diffs"] == base_d:
        outcome = "unchanged"
    elif best_var is not None and base_d is not None and best_var["x360_diffs"] > base_d:
        outcome = "regressed"
    else:
        outcome = "no_variants" if not timed_out else "timeout"

    # Also check clean (no UB, no C++11 auto) best
    if best_clean_var is None:
        clean_outcome = "no_clean_variants"
    elif best_clean_var["x360_diffs"] == 0:
        clean_outcome = "exact"
    elif base_d is not None and best_clean_var["x360_diffs"] < base_d:
        clean_outcome = "improved"
    elif base_d is not None and best_clean_var["x360_diffs"] == base_d:
        clean_outcome = "unchanged"
    else:
        clean_outcome = "regressed"

    # Check if realize_ppc internal bdiff disagrees with stock x360check
    internal_mismatch = sum(
        1 for v in variants
        if v["reported_bdiff"] is not None and v["x360_diffs"] is not None and v["reported_bdiff"] != v["x360_diffs"]
    )
    match_vs_x360_mismatch = sum(
        1 for v in variants
        if v["match_ok"] and v["x360_diffs"] is not None and v["match_diffs"] != v["x360_diffs"]
    )

    attr_first = (attr_row or {}).get("first") or {}
    rec = {
        "address": addr,
        "group": group,
        "symbol": sym,
        "flag": flag,
        "inferred_meta": inv_row["inferred"],
        "category": inv_row["category"],
        "inventory_score": inv_row["score"],
        "inventory_diffs": inv_row["diffs"],
        "size_bytes": size_bytes,
        "sha256": sha256_file(src),
        "sha256_matches_inventory": sha256_file(src).lower() == inv_row["sha256"].lower(),
        "attr_first_why": attr_first.get("why"),
        "attr_want": (attr_row or {}).get("want"),
        "attr_counts": (attr_row or {}).get("counts"),
        "elapsed_s": elapsed,
        "timed_out": timed_out,
        "realize_rc": rc,
        "baseline_x360": base_x360,
        "baseline_match": base_match,
        "parsed": parsed,
        "variants_total": len(variants),
        "counts": {
            "exact": exact_cnt,
            "improved": improved_cnt,
            "unchanged": unchanged_cnt,
            "regressed": regressed_cnt,
            "compile_fail": fail_cnt,
        },
        "outcome": outcome,
        "clean_outcome": clean_outcome,
        "best_variant": best_var,
        "best_clean_variant": best_clean_var,
        "internal_vs_stock_x360_mismatches": internal_mismatch,
        "match_py_vs_x360_mismatches": match_vs_x360_mismatch,
        "variants": variants,
    }
    rec["failure_causes"] = classify_failure(rec) if outcome != "exact" else []
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-answers", type=int, default=12)
    ap.add_argument("--max-compiles", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--only", nargs="*", help="Only run these hex addresses")
    ap.add_argument("--skip-existing", action="store_true")
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    img_sha = sha256_file(IMAGE_PATH)
    assert img_sha == EXPECTED_IMAGE_SHA256, f"Unexpected image SHA256: {img_sha}"
    img_base, img_mem = x360check.image(str(IMAGE_PATH))
    img_bytes = IMAGE_PATH.read_bytes()

    inv = {r["address"]: r for r in json.loads(INVENTORY_PATH.read_text())["results"]}
    attr = json.loads(ATTR_PATH.read_text())["per_case"]

    selected = BENCHMARK_CASES
    if args.only:
        want = {a.upper() for a in args.only}
        selected = [(a, g) for a, g in BENCHMARK_CASES if a in want]

    results = []
    t_all = time.time()
    print(f"Benchmarking {len(selected)} GTA IV TU8 cases (c2 14.00.6251-xbox360, publish df9a955)")
    print(f"image sha256: {img_sha}")
    for i, (addr, group) in enumerate(selected, 1):
        print(f"[{i:2d}/{len(selected)}] {addr} ({group}, {inv[addr]['score']}, {inv[addr]['flag']}) ...", flush=True)
        rec = run_case(
            addr, group, inv[addr], attr.get(addr),
            img_base, img_mem, img_bytes,
            args.max_answers, args.max_compiles, args.jobs, args.timeout,
            args.skip_existing,
        )
        results.append(rec)
        bd = rec["baseline_x360"]["diffs"]
        best_d = rec["best_variant"]["x360_diffs"] if rec["best_variant"] else None
        bc = rec["counts"]
        print(
            f"   -> {rec['outcome']:11s} base_d={bd} best_d={best_d} "
            f"(ex={bc['exact']} imp={bc['improved']} unc={bc['unchanged']} reg={bc['regressed']} fail={bc['compile_fail']}) "
            f"ans={rec['parsed']['num_answers_read']} cmp={rec['parsed']['num_compiles']} "
            f"{rec['elapsed_s']}s causes={rec['failure_causes']}",
            flush=True,
        )

    summary = {
        "publish_commit": "df9a955",
        "compiler": "14.00.6251-xbox360",
        "image_sha256": img_sha,
        "inventory_snapshot": json.loads(INVENTORY_PATH.read_text())["snapshot"],
        "config": {
            "max_answers": args.max_answers,
            "max_compiles": args.max_compiles,
            "jobs": args.jobs,
            "timeout_s": args.timeout,
        },
        "total_cases": len(results),
        "total_elapsed_s": round(time.time() - t_all, 2),
        "case_outcomes": dict(Counter(r["outcome"] for r in results)),
        "case_clean_outcomes": dict(Counter(r["clean_outcome"] for r in results)),
        "variant_totals": {
            k: sum(r["counts"][k] for r in results)
            for k in ("exact", "improved", "unchanged", "regressed", "compile_fail")
        },
        "variants_total": sum(r["variants_total"] for r in results),
        "internal_vs_stock_x360_mismatches": sum(r["internal_vs_stock_x360_mismatches"] for r in results),
        "match_py_vs_x360_mismatches": sum(r["match_py_vs_x360_mismatches"] for r in results),
        "failure_cause_counts": dict(Counter(c for r in results for c in r["failure_causes"])),
        "cases": results,
    }
    (SPRINT / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    with (SPRINT / "results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "address", "group", "category", "flag", "inv_score", "base_x360_diffs",
            "best_x360_diffs", "best_clean_diffs", "outcome", "clean_outcome",
            "variants_total", "exact", "improved", "unchanged", "regressed", "compile_fail",
            "answers_read", "compiles", "elapsed_s", "wanted", "failure_causes",
        ])
        for r in results:
            w.writerow([
                r["address"], r["group"], r["category"], r["flag"], r["inventory_score"],
                r["baseline_x360"]["diffs"],
                r["best_variant"]["x360_diffs"] if r["best_variant"] else "",
                r["best_clean_variant"]["x360_diffs"] if r["best_clean_variant"] else "",
                r["outcome"], r["clean_outcome"],
                r["variants_total"],
                r["counts"]["exact"], r["counts"]["improved"], r["counts"]["unchanged"],
                r["counts"]["regressed"], r["counts"]["compile_fail"],
                r["parsed"]["num_answers_read"], r["parsed"]["num_compiles"],
                r["elapsed_s"],
                " ".join(f"{k}={v}" for k, v in r["parsed"]["wanted_dict"].items()),
                ";".join(r["failure_causes"]),
            ])

    print("\n=== SUMMARY ===")
    print(json.dumps({k: v for k, v in summary.items() if k != "cases"}, indent=2))


if __name__ == "__main__":
    main()
