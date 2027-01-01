import argparse
import collections
import concurrent.futures
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

here = os.path.dirname(os.path.abspath(__file__))
default_fixtures = os.environ.get("EEST_FIXTURES", "")
default_work = os.environ.get("SW_EEST_DIR", "/tmp/sw-eest")
default_out = os.environ.get("SW_EEST_OUT", "/tmp/sw-eest-out")


def run_file(driver, path, extra, timeout):
    rows = []
    note = None
    try:
        r = subprocess.run(
            [driver] + extra + [path], capture_output=True, timeout=timeout, env={"RUST_MIN_STACK": "67108864"}
        )
        text = r.stdout.decode("utf-8", "replace")
        if r.returncode != 0:
            tail = r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
            note = f"crash exit={r.returncode} {tail[0]}"
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or b"").decode("utf-8", "replace")
        note = "timeout"
    for line in text.splitlines():
        parts = line.split("\t")
        if parts[0] == "R" and len(parts) >= 7:
            rows.append(parts[1:7])
        elif parts[0] == "S" and len(parts) == 3:
            rows += [["SKIP", parts[1], path, "-", "0", "fork not supported"]] * int(parts[2])
    if note is not None:
        rows.append(["FAIL", "-", path, "-", "0", note])
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", default=default_fixtures, required=not default_fixtures)
    parser.add_argument("--work", default=default_work)
    parser.add_argument("--out", default=default_out)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--filter", default="")
    parser.add_argument("--fork", default="")
    parser.add_argument("--only", default="")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--way", choices=("direct", "absolute", "committed", "traced"), default="direct")
    parser.add_argument("--jit", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--depth", type=int, default=3)
    args = parser.parse_args()
    driver, = workspace.build(args.work, {"eest_driver": os.path.join(here, "driver.rs")})
    files = []
    for d, _, names in os.walk(args.fixtures):
        for name in names:
            path = os.path.join(d, name)
            if name.endswith(".json") and args.filter in path:
                files.append(path)
    files.sort(key=lambda p: -os.path.getsize(p))
    extra = []
    if args.explain:
        extra.append("--explain")
    if args.jit:
        extra += ["--jit", str(args.jit)]
    if args.way != "direct":
        extra += ["--way", args.way]
    if args.fork:
        extra += ["--fork", args.fork]
    if args.only:
        extra += ["--only", args.only]
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for found in pool.map(lambda p: run_file(driver, p, extra, args.timeout), files):
            rows += found
    by_fork = collections.defaultdict(lambda: [0, 0])
    by_dir = collections.defaultdict(lambda: [0, 0])
    failures = []
    skipped = collections.Counter(row[1] for row in rows if row[0] == "SKIP")
    rows = [row for row in rows if row[0] != "SKIP"]
    for status, fork, path, name, ordinal, detail in rows:
        rel = os.path.relpath(path, args.fixtures)
        group = "/".join(rel.split(os.sep)[:-1][: args.depth])
        ok = status == "PASS"
        by_fork[fork][0 if ok else 1] += 1
        by_dir[group][0 if ok else 1] += 1
        if not ok:
            failures.append("\t".join([fork, rel, name, ordinal, detail]))
    os.makedirs(args.out, exist_ok=True)
    failures.sort()
    open(os.path.join(args.out, "failures.tsv"), "w").write("\n".join(failures) + ("\n" if failures else ""))
    lines = [f"files {len(files)} cases {len(rows)}"]
    total = [0, 0]
    for fork in sorted(by_fork):
        ok, bad = by_fork[fork]
        total[0] += ok
        total[1] += bad
        lines.append(f"fork {fork:9} pass {ok:6} fail {bad:6} rate {100.0 * ok / max(1, ok + bad):.3f}%")
    for fork in sorted(skipped):
        lines.append(f"fork {fork:9} skipped {skipped[fork]:6}, the rules before the Merge are not supported")
    lines.append(f"total         pass {total[0]:6} fail {total[1]:6} rate {100.0 * total[0] / max(1, sum(total)):.3f}%")
    for group in sorted(by_dir):
        ok, bad = by_dir[group]
        lines.append(f"dir {ok:6} {bad:6} {group}")
    summary = "\n".join(lines) + "\n"
    open(os.path.join(args.out, "summary.txt"), "w").write(summary)
    sys.stdout.write(summary)
    print(f"failures: {os.path.join(args.out, 'failures.tsv')}")
    if total[1] or not total[0]:
        sys.exit("eest: %d of %d cases failed" % (total[1], sum(total)))


if __name__ == "__main__":
    main()
