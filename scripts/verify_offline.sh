#!/usr/bin/env bash
set -euo pipefail

# Routine offline verification runner for SINSE.
# Delegates the full Node/TypeScript test suite to `npm test` (same gate as CI verify-core).

echo "[1/10] TypeScript type-check (tsc --noEmit)"
npx tsc --noEmit

echo "[2/10] Node/TypeScript security, contract, runtime & UI tests"
npm test

echo "[3/10] Python bytecode compilation check"
python3 -m compileall -q backend scripts

echo "[4/10] Python unit & regression tests"
python3 -m unittest discover -s backend/tests -v

echo "[5/10] Synthetic demo seed dry-run"
python3 scripts/load_demo_seed.py --mode dry-run

echo "[6/10] Verification shell scripts syntax check"
for sh_script in scripts/*.sh; do
  bash -n "${sh_script}"
done

echo "[7/10] Traceability register path integrity check"
python3 -c '
import re, pathlib
doc = pathlib.Path("docs/TECHNOLOGY_DEBT_REGISTER.md").read_text(encoding="utf-8")
tokens = set(re.findall(r"`((?:backend|server|src|schemas|scripts|docs|tests|\.github)/[A-Za-z0-9_./*-]+)`", doc))
missing = [t for t in sorted(tokens) if "*" not in t and not t.endswith("/") and not t.startswith("caminho/") and not pathlib.Path(t).exists()]
py_tests = set(re.findall(r"`(test_[a-zA-Z0-9_]+\.py)`", doc))
ts_tests = set(re.findall(r"`([a-zA-Z0-9_-]+\.test\.ts)`", doc))
missing += [f"backend/tests/{f}" for f in sorted(py_tests) if not pathlib.Path("backend/tests", f).exists()]
missing += [f"tests/{f}" for f in sorted(ts_tests) if not pathlib.Path("tests", f).exists()]
if missing:
    raise SystemExit(f"Missing paths in TECHNOLOGY_DEBT_REGISTER.md: {missing}")
print(f"OK: {len(tokens)} paths, {len(py_tests)} Python tests, {len(ts_tests)} TS tests verified.")
'

echo "[8/10] Execution index determinism & DAG check"
python3 scripts/build_execution_index.py --check

echo "[9/10] Production build (Vite + esbuild server bundle)"
npm run build

echo "[10/10] JS bundle chunk budget check (<500 kB per chunk)"
python3 -c '
import pathlib
assets = sorted(pathlib.Path("dist/assets").glob("*.js"))
if not assets:
    raise SystemExit("ERROR: No JS chunks found in dist/assets/.")
limit_bytes = 500_000
oversized = []
max_name, max_bytes = "", 0
for path in assets:
    size = path.stat().st_size
    if size > max_bytes:
        max_name, max_bytes = path.name, size
    if size > limit_bytes:
        oversized.append(f"{path.name} ({size / 1000:.2f} kB)")
if oversized:
    raise SystemExit(f"ERROR: JS chunks exceed 500 kB budget: {oversized}")
print(f"OK: {len(assets)} JS chunks within 500 kB budget (largest: {max_name} {max_bytes / 1000:.2f} kB).")
'

