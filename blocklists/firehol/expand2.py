from ipaddress import ip_network
from pathlib import Path
import csv

def expand_cidr_file(path):
    ips = set()
    for line in Path(path).read_text().splitlines():
        net = ip_network(line, strict=False)
        for ip in net:
            ips.add(str(ip))
    return ips

l1_ips = expand_cidr_file("firehol_level1_clean.cidr")
l2_ips = expand_cidr_file("firehol_level2_clean.cidr")

Path("firehol_level1_expanded.txt").write_text("\n".join(sorted(l1_ips)) + "\n")
Path("firehol_level2_expanded.txt").write_text("\n".join(sorted(l2_ips)) + "\n")

all_ips = sorted(l1_ips | l2_ips)

with open("firehol_2025-12_labeled.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["ip", "in_firehol", "firehol_level"])
    for ip in all_ips:
        w.writerow([ip, 1, 1 if ip in l1_ips else 2])

print("Expanded and labeled FireHOL written")
print("Level1 IPs:", len(l1_ips))
print("Level2 IPs:", len(l2_ips))
print("Union IPs:", len(all_ips))

