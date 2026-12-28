#!/bin/bash
# Run the suite in independent parts at the same time. usage: run_parallel.sh PYTHON...
cd "$(dirname "$0")/.." || exit 2
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1
pids=()
for f in tests/test_*.py; do "$@" -m pytest -q -p no:cacheprovider "$f" & pids+=($!); done
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done; exit $rc
