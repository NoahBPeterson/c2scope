"""Functions defined static in src/c2/X.c that another (non-probe) .c file uses without defining its own copy."""
import re, glob, os, sys
files = {f: re.sub(r'__declspec\s*\(\s*\w+\s*\)', '', open(f, encoding='latin-1').read()) for f in glob.glob('src/c2/*.c') if not os.path.basename(f).startswith('probe_')}
DEF = r'(?m)^static\b[^;{=]*?\b(\w+)\s*\([^;{]*\)\s*\{'
defs = {}
for f, s in files.items():
    for n in re.findall(DEF, s):
        defs.setdefault(n, set()).add(f)
own = {}   # every file that defines n (static or not)
for f, s in files.items():
    for n in re.findall(r'(?m)^[A-Za-z_][^;{=()]*?\b(\w+)\s*\([^;{]*\)\s*\{', s):
        own.setdefault(n, set()).add(f)
names = sys.argv[1:] or sorted(defs)
for n in names:
    if n not in defs: continue
    users = [f for f, s in files.items() if f not in own.get(n, ()) and re.search(r'\b%s\s*\(' % re.escape(n), s)]
    if users:
        print(n, 'static in', sorted(defs[n]), 'called from', sorted(users))
