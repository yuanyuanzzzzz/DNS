from datetime import datetime, timedelta
import requests
import pandas as pd
from requests.auth import HTTPBasicAuth
import csv
import os

USERNAME = os.getenv("AIDE_USERNAME", "aide-ucl")
PASSWORD = os.getenv("AIDE_PASSWORD", "63Ed1068a7aa4ab248!")
OPENSEARCH_HOST = "https://os.gcaaide.org"
INDEX_PATTERN = "proxypot-2"
HEADERS = {"Content-Type": "application/json"}

START_DATE = "2026-01-01"
END_DATE = "2026-01-02"

SCROLL_KEEPALIVE = "2m"
PAGE_SIZE = 10000

GENERAL_SOURCE_FIELDS = [
    "protocol",
    "category",
    "startTime",
    "endTime",
    "sessionTimeout",
    "sessionLength",
    "clientIP",
    "clientGeo.asn",
    "clientGeo.as_org",
    "clientGeo.country_name",
    "hostIP",
    "hostGeo.asn",
    "hostGeo.as_org",
    "hostGeo.country_name",
]

SSH_TUNNEL_FIELDS = [
    "clientVersion",
    "loggedIn",
    "tunnels.count",
    "tunnels.inboundIPs",
    "tunnels.inboundPorts",
    "tunnels.outboundIPs",
    "tunnels.types",
]

ALL_SOURCE_FIELDS = GENERAL_SOURCE_FIELDS + SSH_TUNNEL_FIELDS


def daterange(start, end):
    current = start
    while current <= end:
        yield current
        current += timedelta(days=1)


def get_nested(d, dotted_key, default=""):
    """
    Supports dict nesting plus list values.
    If the final value is a list, it returns a semicolon joined string.
    """
    cur = d
    for part in dotted_key.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part, None)
        else:
            return default
        if cur is None:
            return default

    if isinstance(cur, list):
        flat = []
        for x in cur:
            if x is None:
                continue
            if isinstance(x, (dict, list)):
                flat.append(str(x))
            else:
                flat.append(str(x))
        return ";".join(flat)
    return cur


def flatten_hit(hit):
    hit_id = hit.get("_id", "")
    src = hit.get("_source", {}) if isinstance(hit.get("_source", {}), dict) else {}

    row = {"id": hit_id}
    for k in ALL_SOURCE_FIELDS:
        row[k.replace(".", "_")] = get_nested(src, k, "")
    return row


def build_query_for_day(day_dt):
    day_str = day_dt.strftime("%Y-%m-%d")
    return {
        "size": PAGE_SIZE,
        "_source": ALL_SOURCE_FIELDS,
        "query": {
            "bool": {
                "must": [
                    {"term": {"protocol": "ssh"}},
                    {
                        "range": {
                            "startTime": {
                                "gte": f"{day_str}T00:00:00",
                                "lte": f"{day_str}T23:59:59",
                                "format": "yyyy-MM-dd'T'HH:mm:ss",
                            }
                        }
                    },
                    {"range": {"tunnels.count": {"gt": 0}}},
                ]
            }
        },
    }


start_dt = datetime.strptime(START_DATE, "%Y-%m-%d")
end_dt = datetime.strptime(END_DATE, "%Y-%m-%d")

for day_dt in daterange(start_dt, end_dt):
    day_str = day_dt.strftime("%Y-%m-%d")
    print(f"\nQuerying {day_str} (protocol=ssh, tunnels.count>0)")

    query = build_query_for_day(day_dt)

    search_url = f"{OPENSEARCH_HOST}/{INDEX_PATTERN}/_search?scroll={SCROLL_KEEPALIVE}"
    resp = requests.get(
        search_url,
        auth=HTTPBasicAuth(USERNAME, PASSWORD),
        headers=HEADERS,
        json=query,
        timeout=120,
    )
    if resp.status_code != 200:
        print(f"Error {resp.status_code}: {resp.text}")
        continue

    data = resp.json()
    scroll_id = data.get("_scroll_id", "")
    rows = []

    while True:
        hits = data.get("hits", {}).get("hits", [])
        if not hits:
            break

        for hit in hits:
            rows.append(flatten_hit(hit))

        print(f"Retrieved hits {len(hits)} total rows {len(rows)}")

        scroll_query = {"scroll": SCROLL_KEEPALIVE, "scroll_id": scroll_id}
        resp = requests.post(
            f"{OPENSEARCH_HOST}/_search/scroll",
            auth=HTTPBasicAuth(USERNAME, PASSWORD),
            headers=HEADERS,
            json=scroll_query,
            timeout=120,
        )
        if resp.status_code != 200:
            print(f"Scroll error {resp.status_code}: {resp.text}")
            break

        data = resp.json()
        scroll_id = data.get("_scroll_id", "")

    if scroll_id:
        requests.delete(
            f"{OPENSEARCH_HOST}/_search/scroll",
            auth=HTTPBasicAuth(USERNAME, PASSWORD),
            headers=HEADERS,
            json={"scroll_id": scroll_id},
            timeout=120,
        )
    print("Scroll context cleared")

    df = pd.DataFrame(rows)

    if "tunnels_count" in df.columns:
        df["tunnels_count"] = pd.to_numeric(df["tunnels_count"], errors="coerce")

    print("Sanity checks")
    if "protocol" in df.columns:
        print(df["protocol"].value_counts().head(10))
    if "tunnels_count" in df.columns:
        print(df["tunnels_count"].describe())

    out_path = f"../data/daily/ssh_tunnels_day_{day_dt.strftime('%Y%m%d')}.csv"
    df.to_csv(
        out_path,
        index=False,
        quoting=csv.QUOTE_ALL,
        escapechar="\\",
        lineterminator="\n",
    )
    print(f"Saved {out_path} rows {len(df)}")
