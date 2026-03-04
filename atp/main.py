from __future__ import annotations

import os
import time
from typing import Dict, Any, List, Optional

import pandas as pd
import requests

from atp_features import call_lookup_ip, compute_atp_features_from_response


def process_month_csv(
    in_csv: str,
    out_dir: str,
    api_key: str,
    checkpoint_every: int = 500,
    wait_param: str = "true",
) -> str:
    df = pd.read_csv(in_csv)

    if "ip" not in df.columns:
        raise ValueError("input csv must contain column ip")

    if "month" not in df.columns:
        raise ValueError("input csv must contain column month like 2026-01")

    month_val = str(df["month"].iloc[0]).strip()
    if not month_val:
        raise ValueError("month value is empty")

    out_month_dir = os.path.join(out_dir, f"month={month_val}")
    os.makedirs(out_month_dir, exist_ok=True)

    done_path = os.path.join(out_month_dir, "_done_ips.txt")
    done = set()
    if os.path.exists(done_path):
        with open(done_path, "r") as f:
            done = set(x.strip() for x in f if x.strip())

    rows: List[Dict[str, Any]] = []
    done_new: List[str] = []

    with requests.Session() as session:
        for _, row in df.iterrows():
            ip = str(row["ip"]).strip()
            if not ip or ip in done:
                continue

            base_out: Dict[str, Any] = {
                "ip": ip,
                "month": month_val,
            }

            if "traffic_weight" in df.columns and pd.notna(row.get("traffic_weight")):
                base_out["traffic_weight"] = float(row["traffic_weight"])
            if "session_count" in df.columns and pd.notna(row.get("session_count")):
                base_out["session_count"] = int(row["session_count"])

            t0 = time.time()
            try:
                resp = call_lookup_ip(ip, session, api_key)
                feats = compute_atp_features_from_response(resp)
                base_out.update(feats)
                base_out["api_status"] = "ok"
            except Exception as e:
                base_out["api_status"] = "error"
                base_out["api_error"] = str(e)

            base_out["api_latency_ms"] = int((time.time() - t0) * 1000)

            rows.append(base_out)
            done_new.append(ip)

            if len(rows) >= checkpoint_every:
                part_path = os.path.join(out_month_dir, f"part-{int(time.time())}.parquet")
                pd.DataFrame(rows).to_parquet(part_path, index=False)
                rows.clear()

                with open(done_path, "a") as f:
                    for ip2 in done_new:
                        f.write(ip2 + "\n")
                done_new.clear()

        if rows:
            part_path = os.path.join(out_month_dir, f"part-{int(time.time())}.parquet")
            pd.DataFrame(rows).to_parquet(part_path, index=False)

        if done_new:
            with open(done_path, "a") as f:
                for ip2 in done_new:
                    f.write(ip2 + "\n")

    return out_month_dir


def main():
    api_key = os.environ.get("BLOXONE_API_KEY") or os.environ.get("API_KEY")
    if not api_key:
        raise RuntimeError("set env BLOXONE_API_KEY or API_KEY")

    in_csv = "top_ips_2026-01.csv"
    out_dir = "out/features"
    checkpoint_every = 500

    out_path = process_month_csv(
        in_csv=in_csv,
        out_dir=out_dir,
        api_key=api_key,
        checkpoint_every=checkpoint_every,
    )
    print(f"done month output in {out_path}")


if __name__ == "__main__":
    main()