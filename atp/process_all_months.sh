#!/usr/bin/env bash
set -euo pipefail

INPUT_DIR="../data/honeypot"
OUT_DIR="./top_ips"
STATS_CSV="./traffic_summary.csv"
TOP_PERCENT="1.0"

mkdir -p "$OUT_DIR"

shopt -s nullglob
files=( "$INPUT_DIR"/data_????-??-01_to_????-??-??.csv )

if [ ${#files[@]} -eq 0 ]; then
  echo "No matching files found in $INPUT_DIR"
  exit 1
fi

for f in "${files[@]}"; do
  base="$(basename "$f")"
  month="$(echo "$base" | sed -n 's/^data_\([0-9]\{4\}-[0-9]\{2\}\)-01_to_.*/\1/p')"

  if [ -z "$month" ]; then
    echo "Skip unrecognized filename: $base"
    continue
  fi

  out_ip_csv="$OUT_DIR/top_ips_${month}.csv"

  python3 - <<PY
from __future__ import annotations
import os
import math
import pandas as pd

in_csv = r"""$f"""
out_ip_csv = r"""$out_ip_csv"""
stats_csv = r"""$STATS_CSV"""
month = r"""$month"""
top_percent = float(r"""$TOP_PERCENT""")

def gini_from_counts(counts) -> float:
    s = pd.Series(counts, dtype="float64").dropna()
    if s.empty:
        return 0.0
    s = s[s >= 0]
    if s.empty:
        return 0.0
    total = float(s.sum())
    if total <= 0:
        return 0.0
    x = s.sort_values().to_numpy()
    n = x.size
    i = pd.Series(range(1, n + 1), dtype="float64").to_numpy()
    g = (2.0 * (i * x).sum()) / (n * total) - (n + 1.0) / n
    if g < 0:
        g = 0.0
    if g > 1:
        g = 1.0
    return float(g)

df = pd.read_csv(in_csv)

if "clientIP" not in df.columns or "count" not in df.columns:
    raise ValueError("input must contain clientIP and count")

df["clientIP"] = df["clientIP"].astype(str).str.strip()
df = df[df["clientIP"].ne("")].copy()

df["count"] = pd.to_numeric(df["count"], errors="coerce")
df = df.dropna(subset=["count"]).copy()
df["count"] = df["count"].astype("int64")

df = df.sort_values("count", ascending=False).reset_index(drop=True)

total_ips = int(len(df))
if total_ips == 0:
    raise ValueError("no valid rows after cleaning")

total_traffic = int(df["count"].sum())
traffic_gini = gini_from_counts(df["count"])

k = max(1, int(math.ceil(total_ips * (top_percent / 100.0))))
top_df = df.head(k)

top_traffic = int(top_df["count"].sum())
top_share = (top_traffic / total_traffic) if total_traffic > 0 else 0.0

ip_df = pd.DataFrame(
    {
        "ip": top_df["clientIP"].values,
        "month": [month] * len(top_df),
    }
)

os.makedirs(os.path.dirname(out_ip_csv) or ".", exist_ok=True)
ip_df.to_csv(out_ip_csv, index=False)

stats_row = pd.DataFrame(
    [
        {
            "month": month,
            "total_ips": total_ips,
            "top_1_percent_ips": int(k),
            "total_traffic": total_traffic,
            "top_1_percent_traffic": top_traffic,
            "top_1_percent_share": top_share,
            "traffic_gini": traffic_gini,
        }
    ]
)

os.makedirs(os.path.dirname(stats_csv) or ".", exist_ok=True)
write_header = not os.path.exists(stats_csv)
stats_row.to_csv(stats_csv, mode="a", header=write_header, index=False)

print(f"{month} done  top_ips={k}  total_traffic={total_traffic}  top1pct_share={top_share:.6f}  gini={traffic_gini:.6f}")
PY

done

echo "All done"
echo "IP lists saved under: $OUT_DIR"
echo "Summary saved at: $STATS_CSV"