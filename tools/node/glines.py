import sys

def pick(values, q):
    return values[(len(values) - 1) * q // 100] if values else 0

groups = {}
for path in sys.argv[1:]:
    for line in open(path):
        fields = line.rstrip("\n").split("\t")
        if not fields or fields[0] != "G" or len(fields) < 6:
            continue
        key = fields[fields.index("ka") + 1] if "ka" in fields else "-"
        groups.setdefault(key, []).append((int(fields[5]), float(fields[3])))
for key in sorted(groups):
    lags = sorted(lag for lag, _ in groups[key])
    spent = sorted(value for _, value in groups[key])
    print(f"ka={key} blocks={len(lags)} receive_to_commit_ms p50={pick(lags, 50)} p90={pick(lags, 90)} p99={pick(lags, 99)} spent_ms p50={pick(spent, 50):.1f} p90={pick(spent, 90):.1f} p99={pick(spent, 99):.1f}")
