from datetime import datetime
import requests
from requests.auth import HTTPBasicAuth
import pandas as pd

USERNAME = "aide-ucl"
PASSWORD = "63Ed1068a7aa4ab248!"   # do not hardcode real passwords in shared code
OPENSEARCH_HOST = "https://os.gcaaide.org"
INDEX_PATTERN = "proxypot-2"

START_DATE = "2026-02-01"
END_DATE = "2026-02-28"

HEADERS = {"Content-Type": "application/json"}

def fetch_all_ip_counts() -> pd.DataFrame:
    url = f"{OPENSEARCH_HOST}/{INDEX_PATTERN}/_search"

    after_key = None
    rows = []

    while True:
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {
                            "range": {
                                "startTime": {
                                    "gte": f"{START_DATE}T00:00:00",
                                    "lte": f"{END_DATE}T23:59:59",
                                    "format": "yyyy-MM-dd'T'HH:mm:ss"
                                }
                            }
                        }
                    ]
                }
            },
            "aggs": {
                "ip_buckets": {
                    "composite": {
                        "size": 2000,
                        "sources": [
                            {"clientIP": {"terms": {"field": "clientIP.keyword"}}}
                        ],
                        **({"after": after_key} if after_key else {})
                    },
                    "aggs": {
                        "asn": {
                            "terms": {
                                "field": "clientGeo.asn",
                                "size": 1
                            }
                        },
                        "as_org": {
                            "terms": {
                                "field": "clientGeo.as_org.keyword",
                                "size": 1
                            }
                        }
                    }
                }
            }
        }

        resp = requests.post(
            url,
            auth=HTTPBasicAuth(USERNAME, PASSWORD),
            headers=HEADERS,
            json=query,
            timeout=120
        )

        if resp.status_code != 200:
            raise RuntimeError(f"OpenSearch error {resp.status_code}: {resp.text}")

        data = resp.json()
        buckets = data["aggregations"]["ip_buckets"]["buckets"]

        if not buckets:
            break

        for b in buckets:
            ip = b["key"]["clientIP"]
            cnt = b["doc_count"]

            asn_bucket = b["asn"]["buckets"]
            as_org_bucket = b["as_org"]["buckets"]

            asn = asn_bucket[0]["key"] if asn_bucket else None
            as_org = as_org_bucket[0]["key"] if as_org_bucket else None

            rows.append((ip, cnt, asn, as_org))

        after_key = data["aggregations"]["ip_buckets"].get("after_key")
        if not after_key:
            break

    df = pd.DataFrame(rows, columns=["clientIP", "count", "asn", "as_org"])
    df = df.sort_values("count", ascending=False).reset_index(drop=True)
    return df

if __name__ == "__main__":
    df = fetch_all_ip_counts()
    out = f"../data/honeypot/data_{START_DATE}_to_{END_DATE}.csv"
    df.to_csv(out, index=False)
    print(df.head(20).to_string(index=False))
    print("unique IPs:", len(df))
    print("saved:", out)
