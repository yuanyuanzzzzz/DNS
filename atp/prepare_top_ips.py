from __future__ import annotations

import math
import os
import pandas as pd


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


def prepare_top_ips(
    in_csv: str,
    out_ip_csv: str,
    stats_csv: str,
    month: str,
    top_percent: float = 1.0,
):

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

    stats_row.to_csv(
        stats_csv,
        mode="a",
        header=write_header,
        index=False,
    )

    print(f"Month: {month}")
    print(f"Total IPs: {total_ips}")
    print(f"Top 1% IPs: {k}")
    print(f"Total traffic: {total_traffic}")
    print(f"Top 1% traffic: {top_traffic}")
    print(f"Top 1% share: {top_share:.6f}")
    print(f"Traffic gini: {traffic_gini:.6f}")

    return ip_df


if __name__ == "__main__":
    in_csv = "../data/honeypot/data_2026-01-01_to_2026-01-31.csv"
    out_ip_csv = "../data/topips/top_ips_2026-01.csv"
    stats_csv = "traffic_summary.csv"
    month = "2026-01"

    prepare_top_ips(
        in_csv=in_csv,
        out_ip_csv=out_ip_csv,
        stats_csv=stats_csv,
        month=month,
        top_percent=1.0,
    )