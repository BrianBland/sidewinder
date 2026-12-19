import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

default_rpc = os.environ.get("SW_BASE_PUBLIC_RPC", "https://mainnet.base.org")


def fetch(rpc, numbers):
    body = json.dumps(
        [{"jsonrpc": "2.0", "id": n, "method": "eth_getBlockByNumber", "params": [hex(n), False]} for n in numbers]
    ).encode()
    request = urllib.request.Request(rpc, body, {"content-type": "application/json", "user-agent": "clnet-soak"})
    for attempt in range(8):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                items = json.load(response)
            out = {}
            for item in items if isinstance(items, list) else []:
                block = item.get("result") if isinstance(item, dict) else None
                if block:
                    out[item["id"]] = (block["hash"], len(block["transactions"]), int(block["timestamp"], 16), block["parentHash"])
            return out
        except urllib.error.HTTPError as error:
            if error.code != 429:
                return {}
            time.sleep(4 * (attempt + 1))
        except Exception:
            time.sleep(2)
    return {}


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def read(path, offset):
    blocks = []
    stats = []
    done = False
    with open(path) as handle:
        handle.seek(offset)
        while True:
            at = handle.tell()
            line = handle.readline()
            if not line:
                break
            if not line.endswith("\n"):
                handle.seek(at)
                break
            parts = line.rstrip("\n").split("\t")
            if parts[0] == "B":
                blocks.append(
                    {
                        "number": int(parts[1]),
                        "hash": parts[2],
                        "txs": int(parts[3]),
                        "timestamp": int(parts[4]),
                        "millis": int(parts[5]),
                        "latency": int(parts[7]),
                        "parent": parts[10],
                    }
                )
            elif parts[0] == "S":
                stats.append((int(parts[1]), int(parts[3]), int(parts[7])))
            elif parts[0] == "I" and len(parts) > 1 and parts[1] == "done":
                done = True
        offset = handle.tell()
    return blocks, stats, done, offset


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--rpc", default=default_rpc)
    parser.add_argument("--batch", type=int, default=10)
    parser.add_argument("--pause", type=float, default=1.5)
    parser.add_argument("--settle", type=int, default=30)
    parser.add_argument("--deadline", type=float, default=0.0)
    args = parser.parse_args()
    offset = 0
    blocks = []
    stats = []
    pending = []
    seen = set()
    matched = 0
    mismatched = []
    unavailable = 0
    done = False
    while True:
        fresh, more, finished, offset = read(args.log, offset)
        done = done or finished
        blocks += fresh
        stats += more
        for block in fresh:
            if block["hash"] not in seen:
                seen.add(block["hash"])
                pending.append(block)
        expired = args.deadline and time.time() >= args.deadline
        ready = [b for b in pending if done or b["timestamp"] + args.settle <= time.time()]
        if ready and not expired:
            chunk = ready[: args.batch]
            found = fetch(args.rpc, sorted(set(b["number"] for b in chunk)))
            for block in chunk:
                pending.remove(block)
                reference = found.get(block["number"])
                if reference is None:
                    unavailable += 1
                elif reference == (block["hash"], block["txs"], block["timestamp"], block["parent"]):
                    matched += 1
                else:
                    mismatched.append(block["number"])
            time.sleep(args.pause)
        elif (done and not pending) or expired:
            break
        else:
            time.sleep(2)
    numbers = sorted(set(b["number"] for b in blocks))
    if not numbers:
        sys.exit("soak: no blocks")
    span = numbers[-1] - numbers[0] + 1
    gaps = []
    for index in range(1, len(numbers)):
        if numbers[index] != numbers[index - 1] + 1:
            gaps.append((numbers[index - 1] + 1, numbers[index] - 1))
    by_number = {}
    for block in blocks:
        by_number.setdefault(block["number"], block)
    linked = sum(1 for n in numbers[1:] if n - 1 in by_number and by_number[n]["parent"] == by_number[n - 1]["hash"])
    first_ms = min(b["timestamp"] * 1000 + max(0, b["millis"]) for b in blocks)
    last_ms = max(b["timestamp"] * 1000 + max(0, b["millis"]) for b in blocks)
    latencies = [b["latency"] for b in blocks if b["millis"] >= 0]
    print(f"blocks {len(blocks)} unique {len(numbers)} range {numbers[0]}..{numbers[-1]} span {span} missing {span - len(numbers)}")
    print(f"expected_at_200ms {(last_ms - first_ms) // 200 + 1} chain_time_s {(last_ms - first_ms) / 1000:.1f} parent_linked {linked} of {len(numbers) - 1}")
    print("gaps " + " ".join(f"{a}..{b}" for a, b in gaps[:40]) + (f" (+{len(gaps) - 40} more)" if len(gaps) > 40 else ""))
    if latencies:
        print(
            f"latency_ms n {len(latencies)} min {min(latencies)} p50 {percentile(latencies, 0.5)} p90 {percentile(latencies, 0.9)}"
            f" p99 {percentile(latencies, 0.99)} max {max(latencies)}"
        )
    if stats:
        peers = [s[1] for s in stats]
        mesh = [s[2] for s in stats]
        print(
            f"peers samples {len(peers)} min {min(peers)} p10 {percentile(peers, 0.1)} p50 {percentile(peers, 0.5)} max {max(peers)}"
            f" mesh_p50 {percentile(mesh, 0.5)} mesh_min {min(mesh)}"
        )
        bucket = max(1, len(stats) // 15)
        print("peers_over_time " + " ".join(f"{s[0]}s:{s[1]}/{s[2]}" for s in stats[::bucket]))
        first_eight = [s[0] for s in stats if s[1] >= 8]
        after = [s[1] for s in stats if first_eight and s[0] >= first_eight[0]]
        if after:
            print(f"first_8_peers_at {first_eight[0]}s samples_after {len(after)} below_8_after {sum(1 for p in after if p < 8)} min_after {min(after)}")
    print(f"crosscheck matched {matched} mismatched {len(mismatched)} unavailable {unavailable} unchecked {len(pending)}")
    if mismatched:
        print("mismatched " + " ".join(str(n) for n in mismatched[:20]))
        sys.exit(1)


if __name__ == "__main__":
    main()
