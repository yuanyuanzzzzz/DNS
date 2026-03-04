from pathlib import Path

def clean_netset(inp, out):
    lines = []
    for raw in Path(inp).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    Path(out).write_text("\n".join(sorted(set(lines))) + "\n")

clean_netset("firehol_level1.netset", "firehol_level1_clean.cidr")
clean_netset("firehol_level2.netset", "firehol_level2_clean.cidr")

print("Clean CIDR files written")