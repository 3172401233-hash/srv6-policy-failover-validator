#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== compile =="
python3 -m compileall -q srv6_generation_validator tests validate.py run_demo.py

echo "== unit/integration tests =="
python3 -m unittest discover -s tests -v

echo "== seeded acceptance campaign =="
python3 validate.py acceptance --seeds 7,42,101 --fail-on-failure

echo "== demo smoke =="
python3 -m srv6_generation_validator demo >/tmp/srv6-demo.txt
grep -q "gate=PASS" /tmp/srv6-demo.txt
grep -q "朴素故障平面检出证据" /tmp/srv6-demo.txt

echo "All checks passed."
