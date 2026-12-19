import sys

def pick(values, q):
    return values[(len(values) - 1) * q // 100] if values else 0

arguments = sys.argv[1:]
skip = 0
if arguments and arguments[0].startswith("--skip="):
    skip = int(arguments[0].split("=", 1)[1])
    arguments = arguments[1:]
groups = {}
phases = {}
for path in arguments:
    seen = 0
    for line in open(path):
        fields = line.rstrip("\n").split("\t")
        if len(fields) < 6:
            continue
        if fields[0] == "G":
            seen += 1
            if seen <= skip:
                continue
            key = " ".join("%s=%s" % (tag, fields[fields.index(tag) + 1]) for tag in ("ka", "sv", "pw", "pt") if tag in fields) or "-"
            groups.setdefault(key, []).append((int(fields[5]), float(fields[3]), int(fields[1])))
        elif fields[0] == "H":
            phases[int(fields[1])] = {fields[i]: float(fields[i + 1]) for i in range(2, len(fields) - 1, 2)}
for key in sorted(groups):
    rows = groups[key]
    lags = sorted(lag for lag, _, _ in rows)
    spent = sorted(value for _, value, _ in rows)
    print(f"{key} blocks={len(lags)} receive_to_commit_ms p50={pick(lags, 50)} p90={pick(lags, 90)} p99={pick(lags, 99)} spent_ms p50={pick(spent, 50):.1f} p90={pick(spent, 90):.1f} p99={pick(spent, 99):.1f}")
    for label, low, high in (("all", 0, 100), ("p50-p90", 50, 90), ("p90-p99", 90, 99), ("p99+", 99, 100)):
        lo, hi = pick(lags, low), pick(lags, high)
        chosen = [phases[number] for lag, _, number in rows if number in phases and lo <= lag and (lag <= hi if high < 100 else True)]
        if not chosen:
            continue
        names = list(chosen[0].keys())
        means = " ".join(f"{name}={sum(row.get(name, 0.0) for row in chosen) / len(chosen):.1f}" for name in names)
        print(f"  {label} n={len(chosen)} mean_ms {means}")
