from __future__ import annotations

import random
import time
from dataclasses import dataclass
from collections import Counter
from math import log
from datetime import datetime
from typing import Dict, Any, Optional, Iterable

import requests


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


def compute_atp_features_from_response(resp: Dict[str, Any]) -> Dict[str, Any]:
    agg = ATPAggregator()
    for ev in extract_atp_events(resp):
        agg.update(ev)
    return agg.finalize()


def call_lookup_ip(ip: str, session: requests.Session, api_key: str) -> Dict[str, Any]:
    headers = {"Authorization": f"Token {api_key}"}
    params = {"value": ip, "wait": "true"}

    last_err: Optional[Exception] = None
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