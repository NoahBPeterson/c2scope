# /O2 shapes the lifter refused or read wrongly before 2026-12-10 (docs/c2/lift2il.md "Refused shapes"): compiled,
# lifted from their own bytes and recompiled
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_shapes.cpp', "
                     "'/O2 /MD /Gy /TP /GS-')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"error": _r.stderr[-300:]}
for _nm, _what in (("sh_div", "x / 196 - 1, the last add merged"),
                   ("sh_div2", "two quotients in one sum"),
                   ("sh_div33", "an unsigned division with a 33-bit multiplier"),
                   ("sh_strcmp", "strcmp's inline loop"),
                   ("sh_wcscmp", "wcscmp's inline loop"),
                   ("sh_new", "new T[n]'s overflow check"),
                   ("sh_add64", "an __int64 in memory += a pair"),
                   ("sh_callarg", "a call through an argument"),
                   ("sh_half", "signed division by 2 (cdq; sub; sar)"),
                   ("sh_div8", "signed division by 8 (cdq; and; add; sar)"),
                   ("sh_abs", "abs (cdq; xor; sub)"),
                   ("sh_pair", "an __int64 result read in halves")):
    check("lift /O2 shapes: %s" % _what, next((v for k, v in _got.items() if k.startswith("?%s@@" % _nm)), _got.get("error", "?")),
          "MATCH")
