import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
root = os.environ.get("SW_REPO_ROOT", os.path.dirname(os.path.dirname(here)))
crates_dir = os.path.join(root, "crates")
default_work = os.environ.get("SW_CLNET_DIR", "/tmp/sw-clnet")
local_rpc = os.environ.get("SW_BASE_RPC", "")
public_rpc = os.environ.get("SW_BASE_PUBLIC_RPC", "https://mainnet.base.org")


def deps_of(name):
    text = open(os.path.join(crates_dir, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(name, seen):
    if name in seen:
        return
    seen.add(name)
    for dep in deps_of(name):
        closure(dep, seen)


def build(work):
    names = set()
    closure("clnet", names)
    os.makedirs(work, exist_ok=True)
    for name in sorted(names):
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        lines = [
            "[package]",
            f'name = "{name}"',
            'version = "0.0.0"',
            'edition = "2024"',
            "",
            "[lib]",
            f'path = "{clauses.root(name, work, crates_dir)}"',
            "",
            "[dependencies]",
        ]
        for dep in deps_of(name):
            lines.append(f'{dep} = {{ path = "../{dep}" }}')
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    d = os.path.join(work, "clnet_driver")
    os.makedirs(d, exist_ok=True)
    lines = [
        "[package]",
        'name = "clnet_driver"',
        'version = "0.0.0"',
        'edition = "2024"',
        "",
        "[[bin]]",
        'name = "clnet_driver"',
        f'path = "{os.path.join(here, "driver.rs")}"',
        "",
        "[dependencies]",
        'clnet = { path = "../clnet" }',
        'multiaddr = { path = "../multiaddr" }',
        'sys = { path = "../sys" }',
    ]
    open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    members = sorted(names) + ["clnet_driver"]
    ws = [
        "[workspace]",
        'resolver = "2"',
        "members = [" + ", ".join(f'"{m}"' for m in members) + "]",
        "",
        "[profile.release]",
        "opt-level = 3",
        "overflow-checks = true",
        "debug = 1",
        "",
    ]
    open(os.path.join(work, "Cargo.toml"), "w").write("\n".join(ws))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    r = subprocess.run(["cargo", "build", "-q", "--release", "-p", "clnet_driver"], cwd=work, env=env)
    if r.returncode != 0:
        sys.exit("clnet: driver build failed")
    return os.path.join(work, "target", "release", "clnet_driver")


def block_hash(url, number):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(number), False]}
    ).encode()
    request = urllib.request.Request(
        url, data=body, headers={"content-type": "application/json", "user-agent": "clnet-crosscheck"}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read()).get("result")
    except Exception:
        return None
    if not result:
        return None
    return result["hash"], len(result["transactions"]), int(result["timestamp"], 16)


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=default_work)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--target-peers", type=int, default=30)
    parser.add_argument("--udp-port", type=int, default=0)
    parser.add_argument("--checks", type=int, default=24)
    parser.add_argument("--quiet-blocks", action="store_true")
    parser.add_argument("--log", default="")
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--static-port", type=int, default=0)
    parser.add_argument("--no-relay", action="store_true")
    parser.add_argument("--listen-port", type=int, default=0)
    parser.add_argument("--chain", type=int, default=8453)
    parser.add_argument("--public-rpc", default="")
    parser.add_argument("--no-local", action="store_true")
    args = parser.parse_args()
    driver = build(args.work)
    command = [
        driver,
        "--seconds",
        str(args.seconds),
        "--target-peers",
        str(args.target_peers),
        "--udp-port",
        str(args.udp_port),
        "--trace",
        "1" if args.trace else "0",
        "--static-port",
        str(args.static_port),
        "--relay",
        "0" if args.no_relay else "1",
        "--listen-port",
        str(args.listen_port),
        "--chain",
        str(args.chain),
    ]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    log = open(args.log, "w", buffering=1) if args.log else None
    blocks = []
    rejected = 0
    ignored = 0
    agents = {}
    closes = {}
    connected = 0
    inbound = 0
    protocols = {}
    for line in process.stdout:
        if log:
            log.write(line)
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
                    "conn": int(parts[8]),
                }
            )
            if not args.quiet_blocks:
                print(
                    f"block {parts[1]} {parts[2]} txs {parts[3]} time {parts[4]}.{max(0, int(parts[5])):03d}"
                    f" latency_ms {parts[7]} conn {parts[8]}"
                )
        elif parts[0] == "R":
            rejected += 1
            print(line.rstrip("\n"))
        elif parts[0] == "G":
            ignored += 1
        elif parts[0] == "T":
            pass
        elif parts[0] == "P":
            if parts[1] == "connected":
                connected += 1
                inbound += 1 if parts[5] == "false" else 0
            elif parts[1] == "identified":
                agents[parts[3]] = agents.get(parts[3], 0) + 1
            elif parts[1] == "gossip":
                protocols[parts[3]] = protocols.get(parts[3], 0) + 1
            elif parts[1] == "closed":
                key = parts[3] + (" established" if parts[4] == "true" else "")
                closes[key] = closes.get(key, 0) + 1
        else:
            print(line.rstrip("\n"))
        sys.stdout.flush()
    process.wait()
    if log:
        log.close()
    print(f"exit {process.returncode} connected {connected} inbound {inbound} blocks {len(blocks)} rejected {rejected} ignored {ignored}")
    print("agents " + json.dumps(agents, sort_keys=True))
    print("protocols " + json.dumps(protocols, sort_keys=True))
    print("closes " + json.dumps(closes, sort_keys=True))
    if not blocks:
        sys.exit(1 if process.returncode else 2)
    numbers = [b["number"] for b in blocks]
    unique = sorted(set(numbers))
    span = unique[-1] - unique[0] + 1
    print(
        f"range {unique[0]}..{unique[-1]} unique {len(unique)} span {span} missing {span - len(unique)}"
        f" duplicates {len(numbers) - len(unique)}"
    )
    with_millis = [b for b in blocks if b["millis"] >= 0]
    print(f"base_time_millis_present {len(with_millis)} of {len(blocks)}")
    latencies = [b["latency"] for b in with_millis] or [b["latency"] for b in blocks]
    print(
        f"latency_ms min {min(latencies)} p50 {percentile(latencies, 0.5)} mean {statistics.mean(latencies):.1f}"
        f" p95 {percentile(latencies, 0.95)} p99 {percentile(latencies, 0.99)} max {max(latencies)}"
    )
    step = max(1, len(blocks) // max(1, args.checks))
    sample = blocks[::step][: args.checks]
    matched = 0
    mismatched = 0
    unavailable = 0
    for b in sample:
        source = "local"
        found = None if args.no_local or not local_rpc else block_hash(local_rpc, b["number"])
        if found is None:
            source = "public"
            time.sleep(1.0)
            found = block_hash(args.public_rpc or public_rpc, b["number"])
        if found is None:
            unavailable += 1
            print(f"check {b['number']} unavailable")
            continue
        ok = found[0] == b["hash"] and found[1] == b["txs"] and found[2] == b["timestamp"]
        matched += 1 if ok else 0
        mismatched += 0 if ok else 1
        print(f"check {b['number']} {source} {'match' if ok else 'MISMATCH'} {found[0]} txs {found[1]}")
    print(f"crosscheck matched {matched} mismatched {mismatched} unavailable {unavailable}")
    if mismatched or process.returncode:
        sys.exit(1)


if __name__ == "__main__":
    main()
