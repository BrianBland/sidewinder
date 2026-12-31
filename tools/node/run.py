import argparse
import ctypes
import gzip
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import urllib.request

here = os.path.dirname(os.path.abspath(__file__))
root = os.environ.get("SW_REPO_ROOT", os.path.dirname(os.path.dirname(here)))
crates_dir = os.path.join(root, "crates")
default_work = os.environ.get("SW_NODE_DIR", "/tmp/sw-node")
default_rpc = os.environ.get("SW_BASE_RPC", "")
default_chains = os.environ.get("SW_BASE_CHAINS", "")
default_compose = os.environ.get("SW_BASE_COMPOSE", "")
NETWORKS = {"base-mainnet": ("const MAINNET: ChainConfig", "const SEPOLIA: ChainConfig"), "base-sepolia": ("const SEPOLIA: ChainConfig", "const DEVNET: ChainConfig")}
DIRECT = ["chainspec", "genesis", "granary", "clnet", "multiaddr", "coil", "discv5", "elnet", "ethwire", "evm", "follow", "forge", "forkchoice", "keccak", "keyed", "native", "node", "rootd", "roots", "sys", "sysraw", "u256", "sched", "executor", "types", "builder", "engine", "rpc", "rpcserver", "front", "payload", "jwt", "json", "jsonrpc", "http", "rlp", "l1fee", "derive", "precompiles", "l1rpc", "safehead", "secp256k1", "hex", "kzg", "meter", "ledger", "annals", "bal", "beacon", "beaconchain", "beaconapi", "beaconjson", "beaconnet", "beaconservice", "beaconrun", "beaconstate", "beaconstore", "beaconwire", "gossiprules", "gossipsub", "tls", "lightclient", "ethereum", "import", "snap", "snappy", "statetransition", "ethbuilder", "ethmaker", "poolservice", "txpool", "tracer"]


def deps_of(name):
    text = open(os.path.join(crates_dir, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(names):
    seen = set()
    todo = list(names)
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        todo.extend(deps_of(name))
    return sorted(seen)


def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    return rlp_length(len(data), 0x80) + data


def rlp_length(length, offset):
    if length < 56:
        return bytes([offset + length])
    width = (length.bit_length() + 7) // 8
    return bytes([offset + 55 + width]) + length.to_bytes(width, "big")


def header_rlp(header):
    def word(name):
        return bytes.fromhex(header[name][2:])

    def number(name):
        value = int(header[name], 16)
        return value.to_bytes((value.bit_length() + 7) // 8, "big")

    fields = [word("parentHash"), word("sha3Uncles"), word("miner"), word("stateRoot"), word("transactionsRoot"),
              word("receiptsRoot"), word("logsBloom"), number("difficulty"), number("number"), number("gasLimit"),
              number("gasUsed"), number("timestamp"), word("extraData"), word("mixHash"), word("nonce")]
    optional = [("baseFeePerGas", number), ("withdrawalsRoot", word), ("blobGasUsed", number), ("excessBlobGas", number),
                ("parentBeaconBlockRoot", word), ("requestsHash", word)]
    for name, encode in optional:
        if name not in header:
            break
        fields.append(encode(name))
    payload = b"".join(rlp_bytes(field) for field in fields)
    return rlp_length(len(payload), 0xc0) + payload


def commit():
    try:
        found = subprocess.run(["git", "-C", root, "describe", "--always", "--dirty", "--exclude", "*", "--abbrev=12"], capture_output=True, text=True)
    except OSError:
        return "unknown"
    return found.stdout.strip() or "unknown"


def toolchain():
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    return env


def release_of(env):
    said = subprocess.run(["rustc", "--version"], env=env, stdout=subprocess.PIPE, text=True).stdout.split()
    return said[1] if len(said) > 1 else ""


def profile_for(release):
    wanted = os.environ.get("SW_NODE_PROFILE", os.path.join(here, "profile", "rustc-%s.profdata.gz" % release))
    return wanted if os.path.isfile(wanted) else ""


def profiled_releases():
    place = os.path.join(here, "profile")
    names = os.listdir(place) if os.path.isdir(place) else []
    found = [name[len("rustc-"):-len(".profdata.gz")] for name in names if name.startswith("rustc-") and name.endswith(".profdata.gz")]
    return sorted(found, key=lambda release: [int(part) if part.isdigit() else 0 for part in release.split(".")])


def put(path, data):
    data = data if isinstance(data, bytes) else data.encode()
    if os.path.isfile(path) and os.path.getsize(path) == len(data):
        with open(path, "rb") as handle:
            if handle.read() == data:
                return
    with open(path, "wb") as handle:
        handle.write(data)


def build(work, extra=()):
    sys.path.insert(0, os.path.dirname(here))
    import clauses
    env = toolchain()
    build_dir = os.path.join(work, "build")
    members = closure(DIRECT)
    for name in members:
        d = os.path.join(build_dir, name)
        os.makedirs(d, exist_ok=True)
        lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 f'path = "{clauses.root(name, build_dir, crates_dir)}"', "", "[dependencies]"]
        lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        put(os.path.join(d, "Cargo.toml"), "\n".join(lines) + "\n")
    d = os.path.join(build_dir, "node_driver")
    os.makedirs(d, exist_ok=True)
    lines = ["[package]", 'name = "node_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "node_driver"', f'path = "{os.path.join(here, "driver.rs")}"', "", "[dependencies]"]
    lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in DIRECT]
    put(os.path.join(d, "Cargo.toml"), "\n".join(lines) + "\n")
    ws = ["[workspace]", 'resolver = "2"', "members = [" + ", ".join(f'"{m}"' for m in members + ["node_driver"]) + "]", "",
          "[profile.release]", "opt-level = 3", "debug = 1", "codegen-units = 1", 'lto = "fat"', 'panic = "abort"', ""]
    put(os.path.join(build_dir, "Cargo.toml"), "\n".join(ws))
    flags = ["-Ctarget-cpu=%s" % os.environ.get("SW_TARGET_CPU", "native"), "-Awarnings", "-Clink-arg=-Wl,-z,max-page-size=0x200000,-z,separate-loadable-segments"] + os.environ.get("SW_NODE_RUSTFLAGS", "").split()
    profile = "" if extra else profile_for(release_of(env))
    if profile:
        with (gzip.open if profile.endswith(".gz") else open)(profile, "rb") as handle:
            counts = handle.read()
        plain = os.path.join(os.path.abspath(build_dir), "node-%s.profdata" % hashlib.sha256(counts).hexdigest()[:12])
        put(plain, counts)
        flags.append("-Cprofile-use=" + plain)
    flags += extra
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    env["SW_BUILD_COMMIT"] = commit()
    env["RUSTC_WRAPPER"] = os.path.join(here, "named.sh")
    r = subprocess.run(["cargo", "build", "-q", "--release", "-p", "node_driver"], cwd=build_dir, env=env)
    if r.returncode != 0:
        sys.exit("node: driver build failed")
    return os.path.join(build_dir, "target", "release", "node_driver")


JOURNAL_MAGIC = 0x4c4e524a44544f52
STATE_MAGICS = (0x3244544f4f525753, 0x3344544f4f525753, 0x3444544f4f525753)
WORD = (1 << 64) - 1


def checksum(data):
    def mix(state, word):
        stirred = ((state ^ word) * 0xff51afd7ed558ccd) & WORD
        return (((stirred << 29) | (stirred >> 35)) & WORD) ^ (stirred >> 31)
    state = 0x9e3779b97f4a7c15 ^ len(data)
    whole = len(data) // 8 * 8
    for at in range(0, whole, 8):
        state = mix(state, int.from_bytes(data[at:at + 8], "little"))
    return mix(mix(state, int.from_bytes(data[whole:], "little")), 0xc4ceb9fe1a85ec53)


def call(rpc, method, params):
    if not rpc:
        sys.exit("node: this start reads a Base node as an oracle; pass --rpc or set SW_BASE_RPC")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(rpc, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        out = json.load(response)
    if "error" in out:
        sys.exit(method + " failed: " + json.dumps(out["error"]))
    return out["result"]


def enodes(path, start, end):
    if not os.path.exists(path):
        return []
    with open(path) as handle:
        text = handle.read()
    if start:
        text = text[text.find(start):text.find(end)]
    return re.findall(r"enode://[0-9a-f]{128}@[0-9.]+:[0-9]+", text)


def persisted_block(prefix):
    def held(suffix):
        path = prefix + suffix
        return open(path, "rb").read() if os.path.exists(path) else b""
    def word(data, at):
        return int.from_bytes(data[at:at + 8], "little")
    best = None
    for file, suffix in enumerate((".fstate", ".fstate1")):
        data = held(suffix)
        if len(data) < 136 or checksum(data[:-8]) != word(data, len(data) - 8):
            continue
        if word(data, 0) in STATE_MAGICS[1:]:
            epoch = word(data, len(data) - 32)
        elif word(data, 0) == STATE_MAGICS[0] and file == 0:
            epoch = 0
        else:
            continue
        if best is None or epoch > best[0]:
            best = (epoch, word(data, 8))
    journal = held(".fjournal")
    if (best is None or best[0] == 0) and len(journal) >= 40 and word(journal, 0) == JOURNAL_MAGIC and len(journal) == 40 + word(journal, 16) * (8 + 4096) + word(journal, 24):
        return word(journal, 8)
    return best[1] if best else None


def arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=default_work)
    parser.add_argument("--rpc", default=default_rpc)
    parser.add_argument("--anchor", type=int, default=None)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--stride", type=int)
    parser.add_argument("--stride-slots", type=int)
    parser.add_argument("--stride-beside", type=int, choices=(0, 1))
    parser.add_argument("--stride-apart", type=int, choices=(0, 1))
    parser.add_argument("--until", type=int, default=0)
    parser.add_argument("--driver", default="")
    parser.add_argument("--duration", type=int, default=600)
    parser.add_argument("--log", default="")
    parser.add_argument("--genesis", default="")
    parser.add_argument("--datadir", default="")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--coil", default="")
    parser.add_argument("--overlay", default="")
    parser.add_argument("--roots", default="")
    parser.add_argument("--pool-gb", type=int, default=4)
    parser.add_argument("--recover-threads", type=int, default=4)
    parser.add_argument("--arena-gb", type=int, default=48)
    parser.add_argument("--persist", default="")
    parser.add_argument("--persist-every", type=int, default=512)
    parser.add_argument("--persist-pace-mb-s", type=int, default=0)
    parser.add_argument("--persist-pace-alternate", type=int, default=0)
    parser.add_argument("--follow", action="store_true")
    parser.add_argument("--l1", default="")
    parser.add_argument("--l1-beacon", default="")
    parser.add_argument("--l1-dir", default="")
    parser.add_argument("--l1-checkpoint", default="")
    parser.add_argument("--l1-peer", action="append", default=[])
    parser.add_argument("--l1-p2p-port", type=int, default=0)
    parser.add_argument("--l1-beacon-port", type=int, default=0)
    parser.add_argument("--l1-only", type=int, default=0)
    parser.add_argument("--l1-doubt", type=int, default=0)
    parser.add_argument("--undo-blocks", type=int, default=0)
    parser.add_argument("--stray-every", type=int, default=0)
    parser.add_argument("--rewind-crash", type=int, default=0)
    parser.add_argument("--cl-peer", action="append", default=[])
    parser.add_argument("--cl-book", default="")
    parser.add_argument("--probe-rounds", type=int, default=0)
    parser.add_argument("--prewarm", type=int, default=None)
    parser.add_argument("--prewarm-rounds", type=int, default=None)
    parser.add_argument("--checkpoint-pace-mb-s", type=int, default=0)
    parser.add_argument("--checkpoint-depth", type=int, default=0)
    parser.add_argument("--parallel", type=int, default=0)
    parser.add_argument("--miss-profile", action="store_true")
    parser.add_argument("--sync-checkpoints", action="store_true")
    parser.add_argument("--keepalive-ms", type=int, default=0)
    parser.add_argument("--sieve-mb", type=int, default=0)
    parser.add_argument("--value-mb", type=int, default=256)
    parser.add_argument("--jit", type=int, default=0)
    parser.add_argument("--jit-mb", type=int, default=512)
    parser.add_argument("--root-memo-mb", type=int)
    parser.add_argument("--root-lanes", type=int)
    parser.add_argument("--root-hints", type=int)
    parser.add_argument("--scouts", type=int)
    parser.add_argument("--outriders", type=int)
    parser.add_argument("--capture-changes", default="")
    parser.add_argument("--sieve-step", type=int, default=4096)
    parser.add_argument("--sieve-toggle-s", type=int, default=0)
    parser.add_argument("--parallel-toggle-s", type=int, default=0)
    parser.add_argument("--patience", type=int, default=0)
    parser.add_argument("--patience-toggle-s", type=int, default=0)
    parser.add_argument("--patience-alternate", type=int, default=0)
    parser.add_argument("--patience-waits", type=int, default=0)
    parser.add_argument("--runahead", type=int, default=0)
    parser.add_argument("--runahead-alternate", type=int, default=0)
    parser.add_argument("--block-lines", type=int, default=0)
    parser.add_argument("--miss-trace", default="")
    parser.add_argument("--parallel-alternate", type=int, default=0)
    parser.add_argument("--slice-us", type=int, default=0)
    parser.add_argument("--slice-alternate", type=int, default=0)
    parser.add_argument("--checkpoint-pages", type=int, default=0)
    parser.add_argument("--keepalive-toggle-s", type=int, default=0)
    parser.add_argument("--lookahead", type=int, default=0)
    parser.add_argument("--scrub-pages", type=int, default=0)
    parser.add_argument("--scrub-window-ms", type=int, default=60)
    parser.add_argument("--scrub-alternate", type=int, default=0)
    parser.add_argument("--scrub-extent-cap", type=int, default=64)
    parser.add_argument("--fetch-ahead", type=int, default=16384)
    parser.add_argument("--shadow-pool", type=int, default=-1)
    parser.add_argument("--shadow-order", default="insertion")
    parser.add_argument("--shadow-warm", type=int, default=0)
    parser.add_argument("--shadow-parallel", type=int, default=0)
    parser.add_argument("--shadow-budget", type=int, default=200)
    parser.add_argument("--shadow-prespeculate", type=int, default=0)
    parser.add_argument("--shadow-warm-root", type=int, default=0)
    parser.add_argument("--shadow-gas-limit", type=int, default=0)
    parser.add_argument("--shadow-late", type=int, default=0)
    parser.add_argument("--warm-workers", type=int, default=0)
    parser.add_argument("--wrap", default="")
    parser.add_argument("--memory-mb", type=int, default=0)
    parser.add_argument("--unsafe-signer", default="")
    parser.add_argument("--engine-listen", default="")
    parser.add_argument("--engine-jwt", default="")
    parser.add_argument("--engine-warm", type=int, default=1)
    parser.add_argument("--engine-workers", type=int, default=-1)
    parser.add_argument("--engine-order", default="tip", choices=["tip", "insertion"])
    parser.add_argument("--engine-budget", type=int, default=1000)
    parser.add_argument("--engine-inclusion", default="covered", choices=["exact", "covered"])
    parser.add_argument("--engine-reseal-ms", type=int, default=0)
    parser.add_argument("--engine-reseal-txs", type=int, default=1)
    parser.add_argument("--engine-reseal-budget-us", type=int, default=3000)
    parser.add_argument("--rpc-listen", default="")
    parser.add_argument("--metrics-listen", "--metrics", default="")
    parser.add_argument("--rpc-workers", type=int, default=4)
    parser.add_argument("--rpc-history", type=int, default=65536)
    parser.add_argument("--rpc-history-mb", type=int, default=1024)
    parser.add_argument("--rpc-history-gb", type=int, default=64)
    parser.add_argument("--state-history-gb", type=int, default=32)
    parser.add_argument("--proof-history-gb", type=int, default=0)
    parser.add_argument("--rpc-sequencer", default="")
    parser.add_argument("--rpc-cors", default="")
    parser.add_argument("--rpc-max-body-mb", type=int, default=5)
    parser.add_argument("--rpc-max-response-mb", type=int, default=16)
    parser.add_argument("--rpc-max-batch", type=int, default=100)
    parser.add_argument("--rpc-idle-timeout", type=int, default=30)
    parser.add_argument("--graceful", action="store_true")
    parser.add_argument("--network", default="base-mainnet", choices=sorted(NETWORKS))
    return parser


def bootnodes(network):
    if os.path.exists(default_chains):
        return enodes(default_chains, NETWORKS[network][0], NETWORKS[network][1])
    return enodes(os.path.join(root, "fixtures", network, "bootnodes.txt"), "", "")


def plan(args, driver):
    resume = None
    if args.genesis:
        if args.coil or not args.datadir:
            sys.exit("--genesis takes --datadir and no --coil")
        resume = (0, "0x" + "0" * 64, 0)
        anchor = 0
    elif args.coil:
        if not args.overlay or not args.roots:
            sys.exit("--coil needs --overlay and --roots")
        persist = os.path.expanduser(args.persist)
        block = persisted_block(persist) if persist and os.path.exists(persist + ".hashes") else None
        if block is not None:
            table = {}
            for line in open(persist + ".hashes"):
                number, digest, stamp = line.split()
                table[int(number)] = (digest, int(stamp))
            if block not in table:
                sys.exit("persisted rootd block %d missing from %s.hashes" % (block, persist))
            resume = (block, table[block][0], table[block][1])
            anchor = block
        elif args.anchor is None:
            sys.exit("--coil needs --anchor unless --persist holds a resumable state")
        else:
            anchor = args.anchor
    else:
        stages = {stage["name"]: int(stage["block"], 16) for stage in call(args.rpc, "eth_syncing", [])["stages"]}
        if stages["Execution"] != stages["AccountHashing"] or stages["Execution"] != stages["StorageHashing"]:
            sys.exit("oracle plain state is moving: %r" % stages)
        anchor = args.anchor or stages["Execution"]
        if anchor != stages["Execution"]:
            sys.exit("oracle plain state is at %d, not at anchor %d" % (stages["Execution"], anchor))
    if resume is None:
        header = call(args.rpc, "eth_getBlockByNumber", [hex(anchor), False])
    else:
        header = {"hash": resume[1], "timestamp": hex(resume[2]), "stateRoot": "(persisted)"}
    host = args.rpc.split("//", 1)[1].replace("localhost", "127.0.0.1") if args.rpc else ""
    command = [driver, "--rpc", host, "--anchor-number", str(anchor), "--anchor-hash", header["hash"],
               "--anchor-timestamp", str(int(header["timestamp"], 16)), "--count", str(args.count),
               "--duration-ms", str(args.duration * 1000), "--recover-threads", str(args.recover_threads)]
    if args.genesis:
        command += ["--genesis", os.path.expanduser(args.genesis), "--datadir", os.path.expanduser(args.datadir),
                    "--pool-gb", str(args.pool_gb), "--arena-gb", str(args.arena_gb), "--persist-every", str(args.persist_every)]
        if args.persist:
            command += ["--persist", os.path.expanduser(args.persist)]
    if args.stride is not None:
        command += ["--stride", str(args.stride)]
    if args.stride_slots is not None:
        command += ["--stride-slots", str(args.stride_slots)]
    if args.stride_beside is not None:
        command += ["--stride-beside", str(args.stride_beside)]
    if args.stride_apart is not None:
        command += ["--stride-apart", str(args.stride_apart)]
    if args.until:
        command += ["--until", str(args.until)]
    if args.quiet:
        command.append("--quiet")
    if args.graceful:
        command.append("--graceful")
    if args.follow:
        command.append("--follow")
    if args.l1:
        command.extend(["--l1", args.l1, "--l1-beacon", args.l1_beacon, "--l1-only", str(args.l1_only), "--l1-doubt", str(args.l1_doubt)])
    if args.l1 == "network":
        command.extend(["--l1-dir", args.l1_dir, "--l1-p2p-port", str(args.l1_p2p_port), "--l1-beacon-port", str(args.l1_beacon_port)])
        for enode in args.l1_peer:
            command.extend(["--l1-peer", enode])
        if args.l1_checkpoint:
            command.extend(["--l1-checkpoint", args.l1_checkpoint])
    if args.stray_every:
        command.extend(["--stray-every", str(args.stray_every)])
    if args.rewind_crash:
        command.extend(["--rewind-crash", str(args.rewind_crash)])
    if args.undo_blocks:
        command.extend(["--undo-blocks", str(args.undo_blocks)])
    for peer in args.cl_peer:
        command.extend(["--cl-peer", peer])
    if args.cl_book:
        command.extend(["--cl-book", os.path.expanduser(args.cl_book)])
    if args.memory_mb:
        command.extend(["--memory-mb", str(args.memory_mb)])
    if args.unsafe_signer:
        command.extend(["--unsafe-signer", args.unsafe_signer])
    if args.probe_rounds:
        command.extend(["--probe-rounds", str(args.probe_rounds)])
    if args.prewarm is not None:
        command.extend(["--prewarm", str(args.prewarm)])
    if args.prewarm_rounds is not None:
        command.extend(["--prewarm-rounds", str(args.prewarm_rounds)])
    if args.checkpoint_pace_mb_s:
        command.extend(["--checkpoint-pace-mb-s", str(args.checkpoint_pace_mb_s), "--checkpoint-depth", str(args.checkpoint_depth)])
    if args.parallel:
        command.extend(["--parallel", str(args.parallel)])
    if args.patience:
        command.extend(["--patience", str(args.patience), "--patience-toggle-s", str(args.patience_toggle_s), "--patience-alternate", str(args.patience_alternate), "--patience-waits", str(args.patience_waits)])
    if args.runahead:
        command.extend(["--runahead", str(args.runahead), "--runahead-alternate", str(args.runahead_alternate)])
    if args.block_lines:
        command.extend(["--block-lines", str(args.block_lines)])
    if args.parallel_alternate:
        command.extend(["--parallel-alternate", str(args.parallel_alternate)])
    if args.slice_us:
        command.extend(["--slice-us", str(args.slice_us), "--slice-alternate", str(args.slice_alternate)])
    if args.parallel_toggle_s:
        command.extend(["--parallel-toggle-s", str(args.parallel_toggle_s)])
    if args.miss_trace:
        command.extend(["--miss-trace", args.miss_trace])
    if args.miss_profile:
        command.append("--miss-profile")
    if args.sync_checkpoints:
        command.append("--sync-checkpoints")
    if args.checkpoint_pages:
        command += ["--checkpoint-pages", str(args.checkpoint_pages)]
    if args.root_memo_mb is not None:
        command += ["--root-memo-mb", str(args.root_memo_mb)]
    if args.capture_changes:
        command += ["--capture-changes", args.capture_changes]
    if args.root_lanes is not None:
        command += ["--root-lanes", str(args.root_lanes)]
    if args.root_hints is not None:
        command += ["--root-hints", str(args.root_hints)]
    if args.scouts is not None:
        command += ["--scouts", str(args.scouts)]
    if args.outriders is not None:
        command += ["--outriders", str(args.outriders)]
    command += ["--value-mb", str(args.value_mb), "--jit", str(args.jit), "--jit-mb", str(args.jit_mb)]
    if args.sieve_mb:
        command += ["--sieve-mb", str(args.sieve_mb), "--sieve-step", str(args.sieve_step), "--sieve-toggle-s", str(args.sieve_toggle_s)]
    if args.keepalive_ms:
        command += ["--keepalive-ms", str(args.keepalive_ms), "--keepalive-toggle-s", str(args.keepalive_toggle_s)]
    if args.lookahead:
        command.extend(["--lookahead", str(args.lookahead)])
    if args.scrub_pages:
        command.extend(["--scrub-pages", str(args.scrub_pages), "--scrub-window-ms", str(args.scrub_window_ms), "--scrub-alternate", str(args.scrub_alternate), "--scrub-extent-cap", str(args.scrub_extent_cap)])
    command.extend(["--fetch-ahead", str(args.fetch_ahead)])
    if args.shadow_pool >= 0:
        command.extend(["--shadow-pool", str(args.shadow_pool), "--shadow-order", args.shadow_order, "--shadow-warm", str(args.shadow_warm), "--shadow-parallel", str(args.shadow_parallel), "--shadow-budget", str(args.shadow_budget), "--shadow-prespeculate", str(args.shadow_prespeculate), "--shadow-warm-root", str(args.shadow_warm_root), "--shadow-gas-limit", str(args.shadow_gas_limit), "--shadow-late", str(args.shadow_late)])
    if args.warm_workers:
        command.extend(["--warm-workers", str(args.warm_workers)])
    if args.metrics_listen:
        command.extend(["--metrics-listen", args.metrics_listen])
    if args.rpc_listen:
        command.extend([
            "--rpc-listen", args.rpc_listen,
            "--rpc-workers", str(args.rpc_workers),
            "--rpc-history", str(args.rpc_history),
            "--rpc-history-mb", str(args.rpc_history_mb),
            "--rpc-history-gb", str(args.rpc_history_gb),
            "--state-history-gb", str(args.state_history_gb),
            "--proof-history-gb", str(args.proof_history_gb),
            "--rpc-max-body-mb", str(args.rpc_max_body_mb),
            "--rpc-max-response-mb", str(args.rpc_max_response_mb),
            "--rpc-max-batch", str(args.rpc_max_batch),
            "--rpc-idle-timeout", str(args.rpc_idle_timeout),
        ])
        if args.rpc_sequencer:
            command.extend(["--rpc-sequencer", args.rpc_sequencer])
        if args.rpc_cors:
            command.extend(["--rpc-cors", args.rpc_cors])
    if args.engine_listen:
        command.extend(["--engine-listen", args.engine_listen, "--engine-jwt", os.path.expanduser(args.engine_jwt),
                        "--engine-order", args.engine_order, "--engine-budget", str(args.engine_budget), "--engine-warm", str(args.engine_warm),
                        "--engine-inclusion", args.engine_inclusion, "--engine-reseal-ms", str(args.engine_reseal_ms),
                        "--engine-reseal-txs", str(args.engine_reseal_txs), "--engine-reseal-budget-us", str(args.engine_reseal_budget_us),
                        "--rpc-history", str(args.rpc_history), "--rpc-history-mb", str(args.rpc_history_mb),
                        "--rpc-history-gb", str(args.rpc_history_gb), "--state-history-gb", str(args.state_history_gb)])
        if args.engine_workers >= 0:
            command.extend(["--engine-workers", str(args.engine_workers)])
        if resume is None:
            command.extend(["--engine-parent", header_rlp(header).hex()])
    if args.coil:
        os.makedirs(os.path.dirname(os.path.abspath(args.overlay)), exist_ok=True)
        hashes = persist + ".hashes" if resume is not None else os.path.join(args.work, "hashes-%d.txt" % anchor)
        if not os.path.exists(hashes):
            with open(hashes + ".tmp", "w") as out:
                for number in range(max(0, anchor - 256), anchor):
                    out.write("%d %s\n" % (number, call(args.rpc, "eth_getBlockByNumber", [hex(number), False])["hash"]))
            os.rename(hashes + ".tmp", hashes)
        command += ["--coil", os.path.expanduser(args.coil), "--overlay", os.path.expanduser(args.overlay), "--roots",
                    os.path.expanduser(args.roots), "--hashes", hashes, "--pool-gb", str(args.pool_gb), "--arena-gb", str(args.arena_gb)]
        if persist:
            command += ["--persist", persist, "--persist-every", str(args.persist_every), "--persist-pace-mb-s", str(args.persist_pace_mb_s), "--persist-pace-alternate", str(args.persist_pace_alternate)]
    for enode in bootnodes(args.network):
        command += ["--bootnode", enode]
    for enode in enodes(default_compose, "", ""):
        command += ["--peer", enode]
    if args.wrap:
        command = args.wrap.split() + command
    return command, anchor, header


def main():
    args = arguments().parse_args()
    driver = os.path.expanduser(args.driver) or build(args.work)
    if args.build_only:
        print(driver)
        return
    command, anchor, header = plan(args, driver)
    print("anchor %d %s state %s" % (anchor, header["hash"], header["stateRoot"]))
    sys.stdout.flush()
    log = open(args.log, "w") if args.log else None
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, preexec_fn=lambda: ctypes.CDLL(None).prctl(1, signal.SIGTERM))
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda number, frame: process.send_signal(number))
    for line in process.stdout:
        if log is not None:
            log.write(line)
        if not line.startswith("E\t") or "ok" not in line.rstrip("\n").split("\t")[-1:]:
            sys.stdout.write(line)
            sys.stdout.flush()
    process.wait()
    if not args.coil and not args.genesis:
        after = {stage["name"]: int(stage["block"], 16) for stage in call(args.rpc, "eth_syncing", [])["stages"]}
        print("oracle execution stage after run: %d (%s)" % (after["Execution"], "stable" if after["Execution"] == anchor else "MOVED"))
    sys.exit(process.returncode)


if __name__ == "__main__":
    main()
