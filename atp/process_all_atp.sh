#!/usr/bin/env bash
set -euo pipefail

TOP_DIR="test"
OUT_DIR="out/features"
CHECKPOINT_EVERY="500"
MAIN_PY="main.py"

if [ ! -d "$TOP_DIR" ]; then
  echo "Missing folder: $TOP_DIR"
  exit 1
fi

if [ ! -f "$MAIN_PY" ]; then
  echo "Missing file: $MAIN_PY"
  exit 1
fi

if [ -z "${BLOXONE_API_KEY:-}" ] && [ -z "${API_KEY:-}" ]; then
  echo "Missing API key. Set BLOXONE_API_KEY or API_KEY in env."
  exit 1
fi

mkdir -p "$OUT_DIR"

shopt -s nullglob
files=( "$TOP_DIR"/top_ips_*.csv )

if [ ${#files[@]} -eq 0 ]; then
  echo "No files found: $TOP_DIR/top_ips_*.csv"
  exit 1
fi

for f in "${files[@]}"; do
  base="$(basename "$f")"
  month="$(echo "$base" | sed -n 's/^top_ips_\([0-9]\{4\}-[0-9]\{2\}\)\.csv$/\1/p')"

  if [ -z "$month" ]; then
    echo "Skip unrecognized filename: $base"
    continue
  fi

  out_month_dir="$OUT_DIR/month=$month"
  mkdir -p "$out_month_dir"

  echo "Running month=$month  input=$f"

  python3 - <<PY
import os
import sys

from main import process_month_csv

api_key = os.environ.get("BLOXONE_API_KEY") or os.environ.get("API_KEY")
in_csv = r"""$f"""
out_dir = r"""$OUT_DIR"""
checkpoint_every = int(r"""$CHECKPOINT_EVERY""")

out_path = process_month_csv(
    in_csv=in_csv,
    out_dir=out_dir,
    api_key=api_key,
    checkpoint_every=checkpoint_every,
)
print("done month output in", out_path)
PY

done

echo "All done. Outputs under $OUT_DIR"