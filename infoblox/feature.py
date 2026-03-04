from __future__ import annotations

import os
import time
import json
import math
import random
from dataclasses import dataclass
from collections import Counter
from math import log
from datetime import datetime
from typing import Dict, Any, Optional, Iterable, List, Tuple

import requests
import pandas as pd


BASE_URL = "https://csp.eu.infoblox.com/tide/api/services/intel/lookup/indicator/ip"
TIMEOUT = 30
MAX_RETRIES = 4


MACRO_MAP = {
    "Scanner": "Recon",
    "WebAppAttack": "Recon",
    "ExploitKit": "Recon",
    "DNSTunnel": "Recon",
    "Proxy": "Recon",

    "MalwareDownload": "Delivery",
    "Phishing": "Delivery",
    "Scam": "Delivery",
    "UnwantedContent": "Delivery",
    "CompromisedDomain": "Delivery",
    "CompromisedHost": "Delivery",

    "MalwareC2": "C2",
    "MalwareC2DGA": "C2",
    "Bot": "C2",

    "Policy": "Policy",
    "IllegalContent": "Policy",
    "Parked": "Policy",
    "Sinkhole": "Policy",

    "InternetInfrastructure": "Infra",
    "MaliciousNameserver": "Infra",
}


def parse_ts(s: Optional[str]) -> Optional[int]:
    if not s:
        return None
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return int(dt.timestamp())


def entropy(counter: Counter) -> float:
    total = sum(counter.values())
    if total == 0:
        return 0.0
    e = 0.0
    for c in counter.values():
        p = c / total
        e -= p * log(p)
    return e


@dataclass
class ATPAggregator:
    event_count: int = 0
    first_detected: Optional[int] = None
    last_detected: Optional[int] = None
    last_expiration: Optional[int] = None

    max_threat_level: Optional[int] = None
    threat_sum: int = 0
    threat_n: int = 0

    class_counts: Counter = None
    property_counts: Counter = None
    provider_counts: Counter = None
    macro_counts: Counter = None

    def __post_init__(self):
        self.class_counts = Counter()
        self.property_counts = Counter()
        self.provider_counts = Counter()
        self.macro_counts = Counter()

    def update(self, ev: Dict[str, Any]) -> None:
        self.event_count += 1

        d = parse_ts(ev.get("detected"))
        e = parse_ts(ev.get("expiration"))

        if d is not None:
            if self.first_detected is None or d < self.first_detected:
                self.first_detected = d
            if self.last_detected is None or d > self.last_detected:
                self.last_detected = d

        if e is not None:
            if self.last_expiration is None or e > self.last_expiration:
                self.last_expiration = e

        cls = ev.get("class")
        prop = ev.get("property")
        prof = ev.get("profile")

        if cls:
            cls = str(cls)
            self.class_counts[cls] += 1
            macro = MACRO_MAP.get(cls, "Other")
            self.macro_counts[macro] += 1

        if prop:
            self.property_counts[str(prop)] += 1

        if prof:
            self.provider_counts[str(prof)] += 1

        tl = ev.get("threat_level")
        if tl is not None:
            tl_i = int(tl)
            if self.max_threat_level is None or tl_i > self.max_threat_level:
                self.max_threat_level = tl_i
            self.threat_sum += tl_i
            self.threat_n += 1

    def finalize(self) -> Dict[str, Any]:
        mean_tl = self.threat_sum / self.threat_n if self.threat_n else None

        span_days = None
        if self.first_detected is not None and self.last_detected is not None:
            span_days = (self.last_detected - self.first_detected) / 86400.0

        top_class = None
        top_class_frac = 0.0
        if self.event_count and self.class_counts:
            top_class, n = self.class_counts.most_common(1)[0]
            top_class_frac = n / self.event_count

        top_macro = None
        top_macro_frac = 0.0
        if self.event_count and self.macro_counts:
            top_macro, n = self.macro_counts.most_common(1)[0]
            top_macro_frac = n / self.event_count

        return {
            "ti_event_count": self.event_count,
            "ti_class_count": len(self.class_counts),
            "ti_property_count": len(self.property_counts),
            "ti_provider_count": len(self.provider_counts),

            "ti_top_class": top_class,
            "ti_top_class_frac": top_class_frac,
            "ti_class_entropy": entropy(self.class_counts),

            "ti_max_threat_level": self.max_threat_level,
            "ti_mean_threat_level": mean_tl,

            "ti_first_detected_ts": self.first_detected,
            "ti_last_detected_ts": self.last_detected,
            "ti_last_expiration_ts": self.last_expiration,
            "ti_active_span_days": span_days,

            "ti_macro_bucket_count": len(self.macro_counts),
            "ti_macro_top_bucket": top_macro,
            "ti_macro_top_bucket_frac": top_macro_frac,
            "ti_macro_entropy": entropy(self.macro_counts),
        }


def extract_atp_events(resp: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for item in resp.get("results", []) or []:
        params = item.get("params") or {}
        if params.get("source") != "atp":
            continue
        data = item.get("data") or {}
        for ev in data.get("threat", []) or []:
            yield ev


def call_lookup_ip(ip: str, session: requests.Session, api_key: str) -> Dict[str, Any]:
    headers = {"Authorization": f"Token {api_key}"}
    params = {"value": ip, "wait": "true"}

    last_err = None
    for attempt in range(MAX_RETRIES):
        try:
            r = session.get(BASE_URL, headers=headers, params=params, timeout=TIMEOUT)
            if r.status_code == 429:
                sleep_s = (2 ** attempt) + random.random()
                time.sleep(sleep_s)
                last_err = RuntimeError("rate_limited_429")
                continue
            r.raise_for_status()
            return r.json()
        except Exception as e:
            last_err = e
            sleep_s = (2 ** attempt) + random.random()
            time.sleep(sleep_s)

    raise RuntimeError(f"lookup_failed ip={ip} err={last_err}")


def compute_atp_features_from_response(resp: Dict[str, Any]) -> Dict[str, Any]:
    agg = ATPAggregator()
    for ev in extract_atp_events(resp):
        agg.update(ev)
    return agg.finalize()


def process_month_csv(in_csv: str, out_dir: str, api_key: str, checkpoint_every: int = 500) -> str:
    df = pd.read_csv(in_csv)

    if "ip" not in df.columns:
        raise ValueError("input csv must contain column ip")

    if "month" not in df.columns:
        raise ValueError("input csv must contain column month like 2026-01")

    month_val = str(df["month"].iloc[0])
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
        for idx, row in df.iterrows():
            ip = str(row["ip"]).strip()
            if not ip or ip in done:
                continue

            base_out = {
                "ip": ip,
                "month": month_val,
            }

            if "traffic_weight" in df.columns:
                base_out["traffic_weight"] = float(row["traffic_weight"])
            if "session_count" in df.columns:
                base_out["session_count"] = int(row["session_count"])

            try:
                resp = call_lookup_ip(ip, session, api_key)
                feats = compute_atp_features_from_response(resp)
                base_out.update(feats)
                base_out["api_status"] = "ok"
            except Exception as e:
                base_out["api_status"] = "error"
                base_out["api_error"] = str(e)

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
            rows.clear()

        if done_new:
            with open(done_path, "a") as f:
                for ip2 in done_new:
                    f.write(ip2 + "\n")

    return out_month_dir


def main():
    api_key = os.environ.get("BLOXONE_API_KEY") or os.environ.get("API_KEY")
    if not api_key:
        raise RuntimeError("set env BLOXONE_API_KEY or API_KEY")

    in_csv = os.environ.get("IN_CSV", "top_ips_2026-01.csv")
    out_dir = os.environ.get("OUT_DIR", "out/features")

    out_path = process_month_csv(in_csv=in_csv, out_dir=out_dir, api_key=api_key)
    print(f"done month output in {out_path}")


if __name__ == "__main__":
    main()
