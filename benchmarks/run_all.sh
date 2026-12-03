#!/usr/bin/env bash
set -euo pipefail

benchmark_dir="experiments/benchmarks"
python=".venv/bin/python"

for benchmark in filesystem network postgres startup; do
    "$python" -B "$benchmark_dir/eval_${benchmark}.py"
    "$python" -B "$benchmark_dir/eval_${benchmark}.py" --raw
done
"$python" -B "$benchmark_dir/eval_identity.py"
