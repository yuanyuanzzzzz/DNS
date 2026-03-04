from __future__ import annotations

import glob
import os
import re
from collections import Counter, defaultdict

import pandas as pd


def month_from_filename(path: str) -> str:
    base = os.path.basename(path)
    m = re.match(r"top_ips_(\d{4}-\d{2})\.csv$", base)
    if not m:
        raise ValueError(f"unrecognized filename: {base}")
    return m.group(1)


def load_month_set(path: str) -> set[str]:
    df = pd.read_csv(path)
    if "ip" not in df.columns:
        raise ValueError(f"missing ip column: {path}")
    s = set(df["ip"].astype(str).str.strip())
    s.discard("")
    return s


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def main():
    files = sorted(glob.glob("top_ips/top_ips_*.csv"))
    if not files:
        raise RuntimeError("no files found: top_ips/top_ips_*.csv")

    month_sets: dict[str, set[str]] = {}
    month_sizes: dict[str, int] = {}
    freq = Counter()

    for f in files:
        month = month_from_filename(f)
        s = load_month_set(f)
        month_sets[month] = s
        month_sizes[month] = len(s)
        for ip in s:
            freq[ip] += 1

    months = sorted(month_sets.keys())
    total_months = len(months)

    total_rows = sum(month_sizes[m] for m in months)
    unique_ips = len(freq)
    dup_rows = total_rows - unique_ips
    dup_row_share = dup_rows / total_rows if total_rows else 0.0

    print("Overall")
    print(f"months: {total_months}")
    print(f"total rows across months: {total_rows}")
    print(f"unique IPs across all months: {unique_ips}")
    print(f"duplicate rows across months: {dup_rows}")
    print(f"duplicate row share: {dup_row_share:.4f}")
    print()

    thresholds = [2, 3, 6, 9, 12]
    print("IPs that reappear across months")
    for t in thresholds:
        n = sum(1 for _, c in freq.items() if c >= t)
        print(f"count >= {t}: {n}  share_of_unique: {(n / unique_ips if unique_ips else 0.0):.4f}")
    print()

    print("Adjacent month overlap")
    for i in range(len(months) - 1):
        m1 = months[i]
        m2 = months[i + 1]
        s1 = month_sets[m1]
        s2 = month_sets[m2]
        inter = len(s1 & s2)
        jac = jaccard(s1, s2)
        print(f"{m1} to {m2}  overlap: {inter}  jaccard: {jac:.4f}  size1: {len(s1)}  size2: {len(s2)}")
    print()

    print("Top reappearing IPs")
    for ip, c in freq.most_common(20):
        print(f"{ip},{c}")


if __name__ == "__main__":
    main()