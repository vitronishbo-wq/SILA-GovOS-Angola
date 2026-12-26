#!/usr/bin/env bash
set -euo pipefail

# Routine offline verification runner for SINSE.
# Executes both Node test suites (including tests/connectors-client.test.ts)
# without modifying protected package.json or .github/workflows/ci.yml.

echo "[1/7] TypeScript type-check (tsc --noEmit)"
npx tsc --noEmit

echo "[2/7] Node security & connector client contract tests"
npx tsx --test tests/server-security.test.ts tests/connectors-client.test.ts

echo "[3/7] Python bytecode compilation check"
python3 -m compileall -q backend scripts

echo "[4/7] Python unit & regression tests"
python3 -m unittest discover -s backend/tests -v

echo "[5/7] Synthetic demo seed dry-run"
python3 scripts/load_demo_seed.py --mode dry-run

echo "[6/7] Staging verification script syntax check"
bash -n scripts/verify_connectors_staging.sh

echo "[7/7] Production build (Vite + esbuild server bundle)"
npm run build
