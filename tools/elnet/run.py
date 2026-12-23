import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
root = os.environ.get("SW_REPO_ROOT", os.path.dirname(os.path.dirname(here)))
crates_dir = os.path.join(root, "crates")
default_work = os.environ.get("SW_ELNET_DIR", "/tmp/sw-elnet")
default_rpc = os.environ.get("SW_BASE_RPC", "")
default_chains = os.environ.get("SW_BASE_CHAINS", "")
sepolia_rpc = os.environ.get("SW_BASE_SEPOLIA_RPC", "https://sepolia.base.org")
default_compose = os.environ.get("SW_BASE_COMPOSE", "")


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
    closure("elnet", names)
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
    d = os.path.join(work, "elnet_driver")
    os.makedirs(d, exist_ok=True)
    lines = [
        "[package]",
        'name = "elnet_driver"',
        'version = "0.0.0"',
        'edition = "2024"',
        "",
        "[[bin]]",
        'name = "elnet_driver"',
        f'path = "{os.path.join(here, "driver.rs")}"',
        "",
        "[dependencies]",
        'elnet = { path = "../elnet" }',
        'ethwire = { path = "../ethwire" }',
        'discv5 = { path = "../discv5" }',
        'sys = { path = "../sys" }',
    ]
    open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    members = sorted(names) + ["elnet_driver"]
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
    r = subprocess.run(["cargo", "build", "-q", "--release", "-p", "elnet_driver"], cwd=work, env=env)
    if r.returncode != 0:
        sys.exit("elnet: driver build failed")
    return os.path.join(work, "target", "release", "elnet_driver")


def call(rpc, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(rpc, body, {"content-type": "application/json", "user-agent": "elnet-crosscheck"})
    with urllib.request.urlopen(request, timeout=60) as response:
        out = json.load(response)
    if "error" in out:
        sys.exit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def batch_hashes(rpc, numbers, size=200, pause=0.0):
    out = {}
    for at in range(0, len(numbers), size):
        time.sleep(pause)
        chunk = numbers[at : at + size]
        body = json.dumps(
            [{"jsonrpc": "2.0", "id": n, "method": "eth_getBlockByNumber", "params": [hex(n), False]} for n in chunk]
        ).encode()
        request = urllib.request.Request(rpc, body, {"content-type": "application/json", "user-agent": "elnet-crosscheck"})
        items = None
        for attempt in range(10):
            try:
                with urllib.request.urlopen(request, timeout=120) as response:
                    items = json.load(response)
                break
            except urllib.error.HTTPError as error:
                if error.code != 429:
                    raise
                time.sleep(5 * (attempt + 1))
        for item in items or []:
            block = item.get("result") if isinstance(item, dict) else None
            if block is not None:
                out[item["id"]] = (block["hash"][2:], len(block["transactions"]))
    return out


def chain_bootnodes(path, sepolia):
    if not os.path.exists(path):
        return []
    text = open(path).read()
    start = text.find("const SEPOLIA: ChainConfig" if sepolia else "const MAINNET: ChainConfig")
    end = text.find("const DEVNET: ChainConfig" if sepolia else "const SEPOLIA: ChainConfig")
    return re.findall(r'"(enode://[0-9a-f]{128}@[0-9.]+:[0-9]+)"', text[start:end])


def trusted_peers(path):
    if not os.path.exists(path):
        return []
    return re.findall(r"enode://[0-9a-f]{128}@[0-9.]+:[0-9]+", open(path).read())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=default_work)
    parser.add_argument("--rpc", default=default_rpc)
    parser.add_argument("--chains", default=default_chains)
    parser.add_argument("--compose", default=default_compose)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--last", type=int, default=0)
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--no-trusted", action="store_true")
    parser.add_argument("--no-bootnodes", action="store_true")
    parser.add_argument("--no-anchor", action="store_true")
    parser.add_argument("--discover-only", type=int, default=0)
    parser.add_argument("--log", default="")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--sepolia", action="store_true")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args()
    if args.sepolia and args.rpc == default_rpc:
        args.rpc = sepolia_rpc
    if not args.rpc:
        sys.exit("elnet: pass --rpc or set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
    if not args.no_bootnodes and not os.path.exists(args.chains):
        sys.exit("elnet: pass --chains or set SW_BASE_CHAINS to crates/common/chains/src/config.rs of a base/base checkout, or pass --no-bootnodes")
    driver = build(args.work)
    head = call(args.rpc, "eth_getBlockByNumber", ["latest", False])
    head_number = int(head["number"], 16)
    last = args.last or head_number
    first = last - args.count + 1
    anchor = call(args.rpc, "eth_getBlockByNumber", [hex(last), False])["hash"]
    command = [
        driver,
        "--head-number",
        str(head_number),
        "--head-hash",
        head["hash"],
        "--head-timestamp",
        str(int(head["timestamp"], 16)),
        "--duration-ms",
        str(args.duration * 1000),
    ]
    if args.sepolia:
        command += ["--sepolia"]
    if args.discover_only:
        command += ["--discover-only-ms", str(args.discover_only * 1000)]
    else:
        command += ["--first", str(first), "--last", str(last)]
        if not args.no_anchor:
            command += ["--anchor", anchor]
    if not args.no_bootnodes:
        for enode in chain_bootnodes(args.chains, args.sepolia):
            command += ["--bootnode", enode]
    if not args.no_trusted and not args.sepolia:
        for enode in trusted_peers(args.compose):
            command += ["--peer", enode]
    command += args.extra
    print(f"range {first}..{last} ({args.count} blocks) local head {head_number}")
    log = open(args.log, "w", buffering=1) if args.log else None
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    fetched = {}
    for line in process.stdout:
        if log is not None:
            log.write(line)
        parts = line.rstrip("\n").split("\t")
        if parts[0] == "B":
            fetched[int(parts[1])] = (parts[2], int(parts[3]))
        elif parts[0] == "F" or (not args.quiet and parts[0] in ("I", "S", "H", "X", "R", "P")):
            sys.stdout.write(line)
    process.wait()
    if args.discover_only:
        return
    expected = batch_hashes(args.rpc, list(range(first, last + 1)), 20, 1.0) if args.sepolia else batch_hashes(args.rpc, list(range(first, last + 1)))
    verified = 0
    mismatched = []
    missing = []
    for number in range(first, last + 1):
        if number not in fetched:
            missing.append(number)
        elif number not in expected or fetched[number] != expected[number]:
            mismatched.append(number)
        else:
            verified += 1
    order_ok = list(fetched.keys()) == sorted(fetched.keys())
    print(f"verify: fetched {len(fetched)} verified {verified} mismatched {len(mismatched)} missing {len(missing)} in_order {order_ok}")
    if mismatched:
        print("mismatched: " + " ".join(str(n) for n in mismatched[:20]))
    if process.returncode != 0 or mismatched or missing or not order_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
