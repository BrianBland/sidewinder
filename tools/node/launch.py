import argparse
import ctypes
import fcntl
import gzip
import hashlib
import os
import platform
import re
import resource
import secrets
import signal
import subprocess
import sys
import threading
import time

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))

GENESIS_SHA256 = {
    "base-mainnet": "3f4917647eee22e360cfba6bf04ee881019047391e0b3f2dc41a1ccaf89d606e",
    "base-sepolia": "32013d869d58f2a7c67c6e355c813584c13ff84d3021e582205e09d74bb8b741",
}
NETWORKS = ["base-mainnet", "base-sepolia", "ethereum", "sepolia", "hoodi"]
FOREVER_SECONDS = 315_360_000
FOREVER_BLOCKS = 1 << 40
LOG_LIMIT = 256 << 20
USAGE = """usage: ./sidewinder <command> [flags]

  run     start the node: a packed release runs its own binary, a source checkout builds one with cargo first
            --datadir DIR                      sync from the genesis block over public peers, then follow the chain
            --network base-mainnet|base-sepolia   which chain (default base-mainnet)
            --network ethereum|sepolia|hoodi   an Ethereum node instead (docs/ETHEREUM.md)
            --with-l1                          run Base and the Ethereum node that it derives its chain from, two processes
            --l1 URL --l1-beacon URL           derive the chain from an Ethereum node that runs already
            --checkpoint ROOT[,ROOT]           root of a finalized beacon block that you trust. Ethereum and --with-l1 start from it;
                                               alone, Base reads its L1 straight from Ethereum's own network, with no Ethereum node
            --l1-flags "FLAGS"                 --with-l1: more flags for the Ethereum node
            --coil S --overlay O --roots R     start from an imported snapshot instead (docs/NODE.md)
            --rpc-listen 8545                  answer JSON-RPC on this machine (docs/RPC.md)
            --metrics 9100                     serve metrics for Prometheus on this machine (docs/METRICS.md)
            --raw                              print the node's own machine-readable lines instead of a status line
            --no-check                         skip the preflight
            --once                             leave the node down when it dies (otherwise it is started again)
            --build                            build from source even where a packed binary lies beside this file
            every flag of tools/node/run.py is accepted and overrides the defaults chosen here
  check   look at this machine and say what would stop the node, and which binary would run    [--datadir DIR]
            --network NAME, --with-l1          the same as for run
  build   build the node from source and print the path of the binary
  import    turn the state in a reth database into a snapshot     (./sidewinder import --help)
  frontier  build the state-root frontier of a snapshot           (./sidewinder frontier --help)

QUICKSTART.md is the short story (under docs/ in a source checkout); docs/NODE.md has the details."""


def clamp(value, low, high):
    return max(low, min(high, value))


def read(path, mode="r"):
    with open(path, mode) as handle:
        return handle.read()


def write(path, data, mode="w"):
    with open(path, mode) as handle:
        handle.write(data)


def cgroup_limit():
    best = None
    try:
        lines = read("/proc/self/cgroup").splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        if parts[0] == "0":
            base, name = "/sys/fs/cgroup", "memory.max"
        elif "memory" in parts[1].split(","):
            base, name = "/sys/fs/cgroup/memory", "memory.limit_in_bytes"
        else:
            continue
        path = parts[2].strip("/")
        while True:
            try:
                text = read(os.path.join(base, path, name)).strip()
                if text.isdigit() and (best is None or int(text) < best):
                    best = int(text)
            except OSError:
                pass
            if not path:
                break
            path = os.path.dirname(path)
    return best


def total_memory():
    total = 0
    for line in read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            total = int(line.split()[1]) * 1024
    limit = cgroup_limit()
    if limit is not None and 0 < limit < total:
        return limit, True
    return total, False


def core_count():
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 1


CODE_CACHE_MB = 512
CHECKPOINT_ROOM_MB = 2048
REST_MB = 512 + 1024 + CHECKPOINT_ROOM_MB
EACH_BLOCK_AHEAD_MB = 48
LEAST_TRIE_MB = 64
BLOCKS_KEPT_MB = 128
RPC_WORKER_MB = 64 + 128
PEERS_MB = 96
L1_NET_MB = 384
CHECKPOINT_LASTS_S = 1024 * 32 * 12
TRACES_KEPT_MB = 64
TRACE_HELPER_MB = 8


def checkpoint_mb(pool_gb):
    return min(pool_gb * 640, 1280) + 1


def beside_mb(megabytes, memo_mb):
    margin, idle, queue = min(megabytes // 16, 4096), clamp(megabytes // 32, 64, 512), clamp(megabytes // 64, 128, 512)
    return 512 + BLOCKS_KEPT_MB + margin + idle + 3 * queue + memo_mb


def rpc_mb(sizes):
    serving = 256 + 256 + sizes["rpc_history_mb"] + sizes["rpc_workers"] * (RPC_WORKER_MB + sizes["rpc_answer_mb"])
    blocks = 256 + sizes["rpc_history_gb"] * 1024 // 400 + 1
    states = sum(320 + sizes[name] * 16 for name in ("state_history_gb", "proof_history_gb") if sizes[name])
    traces = TRACES_KEPT_MB + sizes["rpc_workers"] * (TRACE_HELPER_MB + sizes["rpc_answer_mb"])
    return serving + blocks + states + traces


def sizing(cores, memory_bytes, rpc=False, trie_mb=LEAST_TRIE_MB, ethereum=False, l1_net=False):
    megabytes = (memory_bytes >> 20) - (L1_NET_MB if l1_net else 0)
    budget = megabytes // 2
    sizes = {
        "trie_mb": trie_mb,
        "pool_gb": clamp(megabytes // 4096, 1, 16),
        "value_mb": clamp(megabytes // 16, 64, 2048),
        "sieve_mb": clamp(megabytes // 16, 0, 4096),
        "jit_mb": clamp(megabytes // 32, 64, 512),
        "memo_mb": clamp(megabytes // 24, 64, 768),
        "lookahead": clamp(min(cores, megabytes // 1024), 4, 32),
        "rpc_workers": clamp(cores // 4, 2, 4),
        "rpc_answer_mb": 64 if ethereum else 16,
        "rpc_history_mb": clamp(megabytes // 32, 64, 1024),
        "rpc_history_gb": clamp(megabytes // 1024, 4, 64),
        "state_history_gb": clamp(megabytes // 2048, 4, 32),
        "proof_history_gb": 1 if ethereum else 0,
        "txpool_mb": 32,
        "txpool_blob_mb": 64,
    }
    sizes["rest_mb"] = REST_MB + sizes["memo_mb"] + clamp(megabytes // 32, 64, 512) + sizes["lookahead"] * EACH_BLOCK_AHEAD_MB

    def total():
        return sizes["pool_gb"] * 1024 + sizes["value_mb"] + sizes["sieve_mb"] + sizes["jit_mb"] + CODE_CACHE_MB

    def need():
        beside = max(sizes["rest_mb"] - CHECKPOINT_ROOM_MB, beside_mb(megabytes, sizes["memo_mb"]))
        fixed = trie_mb + checkpoint_mb(sizes["pool_gb"]) + beside
        return total() + fixed + (rpc_mb(sizes) if rpc else 0) + (PEERS_MB + sizes["txpool_mb"] + sizes["txpool_blob_mb"] if ethereum else 0)

    def tight():
        return total() > budget or need() > megabytes

    shrinkable = [("sieve_mb", 0), ("value_mb", 64), ("jit_mb", 64)] + ([("rpc_history_mb", 64), ("rpc_workers", 2)] if rpc else [])
    for name, floor in shrinkable:
        while tight() and sizes[name] > floor:
            sizes[name] = max(floor, sizes[name] // 2)
    while tight() and sizes["pool_gb"] > 1:
        sizes["pool_gb"] -= 1
    if need() > megabytes:
        sizes["proof_history_gb"] = 0
    for name, most in (("txpool_mb", 256), ("txpool_blob_mb", 1024)) if ethereum else ():
        while sizes[name] < most and need() + sizes[name] <= megabytes:
            sizes[name] *= 2
    sizes["cache_mb"] = total()
    sizes["rpc_mb"] = rpc_mb(sizes) if rpc else 0
    sizes["need_mb"] = need() + (L1_NET_MB if l1_net else 0)
    sizes["fits"] = not tight()
    sizes["parallel"] = clamp(cores // 4, 2, 8)
    sizes["recover_threads"] = clamp(cores // 8, 1, 4)
    sizes["arena_gb"] = clamp((megabytes - sizes["cache_mb"] - sizes["rest_mb"] - sizes["rpc_mb"]) // 1024, trie_mb // 1024 + 1, 48)
    sizes["root_lanes"] = clamp(cores // 2, 1, 8)
    return sizes


def default_flags(sizes):
    return [
        "--quiet", "--graceful",
        "--count", str(FOREVER_BLOCKS), "--duration", str(FOREVER_SECONDS),
        "--parallel", str(sizes["parallel"]), "--recover-threads", str(sizes["recover_threads"]),
        "--lookahead", str(sizes["lookahead"]), "--root-lanes", str(sizes["root_lanes"]),
        "--patience", "32", "--patience-waits", "4", "--runahead", "1",
        "--pool-gb", str(sizes["pool_gb"]), "--arena-gb", str(sizes["arena_gb"]),
        "--value-mb", str(sizes["value_mb"]), "--sieve-mb", str(sizes["sieve_mb"]),
        "--jit", "16", "--jit-mb", str(sizes["jit_mb"]), "--root-memo-mb", str(sizes["memo_mb"]),
        "--checkpoint-pace-mb-s", "32", "--checkpoint-depth", "4", "--persist-pace-mb-s", "32",
        "--rpc-workers", str(sizes["rpc_workers"]), "--rpc-history-mb", str(sizes["rpc_history_mb"]),
        "--rpc-history-gb", str(sizes["rpc_history_gb"]), "--state-history-gb", str(sizes["state_history_gb"]),
    ]


def genesis_file(network, datadir):
    wanted = GENESIS_SHA256[network]
    path = os.path.join(datadir, "genesis.json")
    if os.path.exists(path) and hashlib.sha256(read(path, "rb")).hexdigest() == wanted:
        return path
    packed = os.path.join(root, "fixtures", network, "genesis.json.gz")
    try:
        with gzip.open(packed) as handle:
            data = handle.read()
    except (OSError, EOFError) as error:
        sys.exit("sidewinder: cannot read the genesis file %s: %s" % (packed, error))
    found = hashlib.sha256(data).hexdigest()
    if found != wanted:
        sys.exit("sidewinder: %s is not the %s genesis: sha256 %s, expected %s. Restore it with git checkout." % (packed, network, found, wanted))
    write(path + ".tmp", data, "wb")
    os.rename(path + ".tmp", path)
    return path


def claim_network(network, datadir):
    path = os.path.join(datadir, "network")
    if os.path.exists(path):
        found = read(path).strip()
        if found != network:
            sys.exit("sidewinder: %s holds %s, not %s. Use another --datadir or pass --network %s." % (datadir, found, network, found))
    else:
        write(path, network + "\n")


def lock(datadir):
    handle = open(os.path.join(datadir, "LOCK"), "a+")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.seek(0)
        owner = handle.read().strip() or "unknown"
        handle.close()
        sys.exit("sidewinder: another node is using %s (pid %s). Stop it first." % (datadir, owner))
    handle.truncate(0)
    handle.write("%d\n" % os.getpid())
    handle.flush()
    return handle


def machine(rpc=False, share=None, trie_mb=LEAST_TRIE_MB, ethereum=False, l1_net=False):
    memory, bounded = total_memory()
    memory = share(memory) if share else memory
    cores = core_count()
    return {"memory": memory, "bounded": bounded, "cores": cores, "sizes": sizing(cores, memory, rpc, trie_mb, ethereum, l1_net)}


def serves(argv):
    return any(word.split("=", 1)[0] in ("--rpc-listen", "--engine-listen") for word in argv)


def raise_open_files():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
    if soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (ValueError, OSError):
            pass


class Log:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.handle = open(path, "a")
        self.tail = []

    def write(self, line):
        with self.lock:
            self.handle.write(line)
            self.tail.append(line)
            del self.tail[:-12]
            if self.handle.tell() > LOG_LIMIT:
                self.handle.close()
                os.replace(self.path, self.path + ".1")
                self.handle = open(self.path, "a")

    def flush(self):
        with self.lock:
            self.handle.flush()

    def close(self):
        with self.lock:
            self.handle.close()


def die_with_parent():
    try:
        ctypes.CDLL(None).prctl(1, signal.SIGTERM)
    except (OSError, AttributeError):
        pass


class Raw:
    halted = None

    def aside(self, line):
        pass

    def stopping(self, out):
        pass

    def show(self, line, pid, out):
        if line.startswith("F\thalted\t") and line.strip() != "F\thalted\t-":
            self.halted = line.strip().split("\t", 2)[2]
        if not line.startswith("E\t") or not line.rstrip("\n").endswith("\tok"):
            out.write(line)
            out.flush()

    def ended(self, code, interrupts, log, out):
        return 0 if code == 0 else 1


ECHO_SECONDS = 0.25
QUICK_SECONDS = 60
MOST_QUICK_ENDS = 5
LONGEST_REST = 60


class Supervisor:
    """Runs the node, passes signals on, and starts it again when it dies without having been asked to."""

    def __init__(self, log, out):
        self.log, self.out, self.signals, self.process, self.view = log, out, [], None, None
        self.asked = threading.Event()

    def on_signal(self, number, frame):
        now = time.monotonic()
        if self.signals and now - self.signals[-1] < ECHO_SECONDS:
            return
        self.signals.append(now)
        self.asked.set()
        if self.process is None:
            return
        try:
            if len(self.signals) == 1:
                self.view.stopping(self.out)
                self.process.send_signal(signal.SIGTERM)
            else:
                self.process.kill()
        except OSError:
            pass

    def drain(self, process, view):
        for line in process.stderr:
            self.log.write(line)
            view.aside(line)

    def once(self, command, view):
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", preexec_fn=die_with_parent)
        self.view, self.process = view, process
        if self.signals:
            process.send_signal(signal.SIGTERM)
        drainer = threading.Thread(target=self.drain, args=(process, view), daemon=True)
        drainer.start()
        self.log.write("START\t%s\t%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(command)))
        while True:
            try:
                line = process.stdout.readline()
            except InterruptedError:
                continue
            if not line:
                break
            self.log.write(line)
            view.show(line, process.pid, self.out)
        code = process.wait()
        self.process = None
        drainer.join(5)
        process.stdout.close()
        process.stderr.close()
        self.log.write("END\t%s\tcode=%d\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), code))
        self.log.flush()
        return view.ended(code, len(self.signals), self.log, self.out)

    def say(self, text):
        self.log.write("I\tlauncher\t%s\n" % text)
        self.out.write(text + "\n")
        self.out.flush()

    def run(self, command, view, again):
        began, starts, quick = time.monotonic(), 1, 0
        while True:
            code = self.once(command, view)
            lived = time.monotonic() - began
            if code == 0 or self.signals or again is None or view.halted is not None or (starts == 1 and lived < QUICK_SECONDS):
                return code
            quick = quick + 1 if lived < QUICK_SECONDS else 0
            if quick == MOST_QUICK_ENDS:
                self.say("The node ended %d times within a minute of its start, so it is not started again." % quick)
                return code
            rest = min(2 ** quick, LONGEST_REST)
            self.say("Starting the node again in %d s (--once leaves it down)." % rest)
            if self.asked.wait(rest):
                return code
            began, starts = time.monotonic(), starts + 1
            command, view = again()


def supervise(command, log, view, out=sys.stdout, again=None):
    supervisor = Supervisor(log, out)
    signal.signal(signal.SIGINT, supervisor.on_signal)
    signal.signal(signal.SIGTERM, supervisor.on_signal)
    return supervisor.run(command, view, again)


def refuse_platform():
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        sys.exit("sidewinder: %s on %s: sidewinder runs on x86-64 Linux only. Its store uses io_uring and its JIT emits x86-64 code; use an x86-64 Linux machine or virtual machine." % (platform.machine() or "unknown", sys.platform))


def run_parser():
    parser = argparse.ArgumentParser(prog="sidewinder run", allow_abbrev=False, add_help=False)
    parser.add_argument("--datadir", default="")
    parser.add_argument("--network", default="base-mainnet", choices=NETWORKS)
    parser.add_argument("--with-l1", action="store_true")
    parser.add_argument("--l1-flags", default="")
    parser.add_argument("--checkpoint", default="")
    parser.add_argument("--coil", default="")
    parser.add_argument("--overlay", default="")
    parser.add_argument("--roots", default="")
    parser.add_argument("--persist", default="")
    parser.add_argument("--genesis", default="")
    parser.add_argument("--work", default=os.environ.get("SW_NODE_DIR", os.path.join(root, "target", "node")))
    parser.add_argument("--driver", default="")
    parser.add_argument("--log", default="")
    parser.add_argument("--target-cpu", default=os.environ.get("SW_TARGET_CPU", "native"))
    parser.add_argument("--status-every", type=float, default=5.0)
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--no-check", action="store_true")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("-h", "--help", action="store_true")
    return parser


def build(run, work, target_cpu):
    os.environ["SW_TARGET_CPU"] = target_cpu
    fresh = not os.path.exists(os.path.join(work, "build", "target", "release", "node_driver"))
    sys.stdout.write("building the node with cargo for target-cpu=%s%s\n" % (target_cpu, " (the first build takes a few minutes)" if fresh else ""))
    release, known = run.release_of(run.toolchain()), run.profiled_releases()
    if known and not run.profile_for(release):
        sys.stdout.write("rustc %s has no profile here, so the node will be slower than with rustc %s (rustup toolchain install %s, then RUSTUP_TOOLCHAIN=%s ./sidewinder run ...)\n" % ((release,) + (known[-1],) * 3))
    sys.stdout.flush()
    os.makedirs(work, exist_ok=True)
    return run.build(work)


def binary_choice(wants_build, target_cpu):
    import packed
    import preflight
    release = packed.manifest(root)
    if release is None or wants_build:
        if not packed.has_sources(root):
            return {"refusal": "this is a packed release without the sources, so there is nothing to build; %s" % packed.SOURCE_HINT}
        return {"source": True, "target_cpu": target_cpu}
    return packed.choose(root, release, preflight.cpu_flags(), packed.libc_version())


def l1_place(home):
    return os.path.join(home, "l1")


def kept_root(home):
    try:
        words = read(os.path.join(l1_place(home), "given")).split()
    except OSError:
        return ""
    if words[:1] == ["contradicted"]:
        sys.exit("sidewinder: the light client stopped because what it was told contradicts itself. Pass --checkpoint with the root of a finalized block that you trust.")
    if len(words) != 2:
        return ""
    followed = os.path.exists(os.path.join(l1_place(home), "checkpoint"))
    if not followed and time.time() - float(words[1]) > CHECKPOINT_LASTS_S:
        sys.exit("sidewinder: the --checkpoint given last is more than 4 days old, and no final block was followed from it. Pass a newer one.")
    return words[0]


def keep_root(home, root):
    os.makedirs(l1_place(home), exist_ok=True)
    path = os.path.join(l1_place(home), "given")
    with open(path + ".new", "w") as handle:
        handle.write("%s %d\n" % (root, time.time()))
    os.replace(path + ".new", path)


def jwt_file(home):
    path = os.path.join(home, "jwt.hex")
    if not os.path.exists(path):
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    return path


def passed(rest, name):
    found = ""
    for word, after in zip(rest, rest[1:] + [""]):
        if word == name or word.startswith(name + "="):
            found = word[len(name) + 1:] or after
    return found


def reads_l1_network(own, rest, home):
    source = passed(rest, "--l1")
    for root in filter(None, own.checkpoint.split(",")):
        if not re.fullmatch("(0x)?[0-9a-fA-F]{64}", root):
            sys.exit("sidewinder: --checkpoint takes the root of a finalized beacon block, 32 bytes in hex, not " + root)
    if source not in ("", "network"):
        if own.checkpoint:
            sys.exit("sidewinder: --checkpoint makes the node read L1 from Ethereum's own network, --l1 from a node of yours. Leave one of them out.")
        return False
    if own.with_l1:
        return False
    if own.checkpoint or passed(rest, "--l1-checkpoint") or kept_root(home):
        return True
    if source:
        sys.exit("sidewinder: to read L1 from Ethereum's own network the node needs --checkpoint ROOT, the root of a finalized beacon block that you trust.")
    return False


def plan_run(argv, run, share=None):
    own, rest = run_parser().parse_known_args(argv)
    if own.help:
        print(USAGE)
        sys.exit(0)
    snapshot = bool(own.coil)
    if snapshot and not (own.overlay and own.roots):
        sys.exit("sidewinder: --coil needs --overlay and --roots (docs/NODE.md, Snapshots)")
    if not snapshot and not own.datadir and not own.build_only:
        sys.exit("sidewinder: run needs --datadir DIR (a new or existing directory for the chain state)\n\n" + USAGE)
    home = os.path.dirname(os.path.abspath(os.path.expanduser(own.overlay))) if snapshot else os.path.abspath(os.path.expanduser(own.datadir or "."))
    l1_net = reads_l1_network(own, rest, home)
    given = machine(serves(rest), share, l1_net=l1_net)
    flags = default_flags(given["sizes"]) + (["--memory-mb", str(given["memory"] >> 20)] if share else [])
    if "--until" not in rest and not passed(rest, "--engine-listen"):
        flags.append("--follow")
    flags += ["--network", own.network, "--work", own.work]
    if l1_net:
        flags += ["--l1", "network", "--l1-dir", l1_place(home), "--l1-checkpoint", own.checkpoint or passed(rest, "--l1-checkpoint") or kept_root(home)]
    if snapshot:
        persist = own.persist or os.path.join(home, "rootd")
        flags += ["--coil", own.coil, "--overlay", own.overlay, "--roots", own.roots, "--persist", persist, "--cl-book", os.path.join(home, "clbook")]
    else:
        flags += ["--datadir", home, "--cl-book", os.path.join(home, "clbook")]
        if own.persist:
            flags += ["--persist", own.persist]
    args = run.arguments().parse_args(flags + rest)
    return own, args, home, snapshot


def driver_of(own, run):
    choice = {"given": os.path.expanduser(own.driver)} if own.driver else binary_choice(own.build, own.target_cpu)
    if "refusal" in choice:
        sys.exit("sidewinder: " + choice["refusal"])
    if "path" in choice:
        sys.stdout.write("using the packed %s binary of commit %s (%s)\n" % (choice["level"], choice["commit"], choice["why"]))
    return choice


def checked(own, places):
    if own.no_check:
        return
    import preflight
    if not all([preflight.report(preflight.preflight(*place)) for place in places]):
        sys.exit("sidewinder: not starting. Fix the lines marked FAIL, or pass --no-check to try anyway.")


def with_checkpoint(own):
    if own.checkpoint:
        own.l1_flags += " --checkpoint " + own.checkpoint


def run_ethereum(own, rest, run):
    import l1_launch
    if not own.datadir:
        sys.exit("sidewinder: run needs --datadir DIR (a new or existing directory for the chain state)\n\n" + USAGE)
    with_checkpoint(own)
    home = os.path.abspath(os.path.expanduser(own.datadir))
    given, choice = l1_launch.machine(own.network, home, own.genesis), driver_of(own, run)
    checked(own, [(home, own.network, given, choice)])
    held = l1_launch.prepare(home, own.network)
    driver = choice.get("path") or choice.get("given") or build(run, own.work, own.target_cpu)
    raise_open_files()
    log = Log(own.log or os.path.join(home, "sidewinder.log"))
    sys.stdout.write("starting %s in %s. Everything the node prints goes to %s\n" % (own.network, home, log.path))
    sys.stdout.flush()
    code = l1_launch.run_alone(own, rest, driver, home, log, given)
    log.close()
    held.close()
    return code


def run_with_l1(own, argv, run):
    import l1_launch
    if own.network not in l1_launch.L1_OF or own.coil or not own.datadir:
        sys.exit("sidewinder: --with-l1 needs --datadir DIR and --network base-mainnet or base-sepolia")
    with_checkpoint(own)
    share = lambda which: lambda memory: l1_launch.shares(memory)[which]
    homes, choice = l1_launch.homes(own.datadir, own.network), driver_of(own, run)
    given = l1_launch.machine(l1_launch.L1_OF[own.network], homes[1], "", share(1))
    checked(own, [(homes[0], own.network, machine(serves(argv), share(0)), choice), (homes[1], l1_launch.L1_OF[own.network], given, choice)])
    held = [l1_launch.prepare(homes[0], own.network), l1_launch.prepare(homes[1], l1_launch.L1_OF[own.network])]
    own, args, home, _ = plan_run(argv + ["--datadir", homes[0]], run, share(0))
    with_checkpoint(own)
    if args.l1:
        sys.exit("sidewinder: --with-l1 brings its own L1. Leave --l1 and --l1-beacon out, or --with-l1.")
    args.genesis = own.genesis or genesis_file(own.network, home)
    driver = choice.get("path") or choice.get("given") or build(run, own.work, own.target_cpu)
    raise_open_files()
    command, _, _ = run.plan(args, driver)
    sys.stdout.write("starting %s in %s and %s in %s. Each writes everything it prints to sidewinder.log in its directory\n" % (own.network, homes[0], l1_launch.L1_OF[own.network], homes[1]))
    sys.stdout.flush()
    code = l1_launch.run_pair(own, command, driver, homes[1], given, lambda name: Log(os.path.join(homes[name == "ethereum"], "sidewinder.log")))
    for handle in held:
        handle.close()
    return code


def command_run(argv):
    refuse_platform()
    sys.path.insert(0, here)
    import run
    asked, rest = run_parser().parse_known_args(argv)
    if not asked.help and not asked.build_only:
        if asked.with_l1:
            return run_with_l1(asked, argv, run)
        if asked.network not in GENESIS_SHA256:
            return run_ethereum(asked, rest, run)
        if asked.l1_flags:
            sys.exit("sidewinder: --l1-flags is for the Ethereum node that --with-l1 starts")
    own, args, home, snapshot = plan_run(argv, run)
    choice = {"given": os.path.expanduser(own.driver)} if own.driver else binary_choice(own.build or own.build_only, own.target_cpu)
    if own.build_only:
        if "refusal" in choice:
            sys.exit("sidewinder: " + choice["refusal"])
        print(build(run, own.work, own.target_cpu))
        return 0
    if not own.no_check:
        import preflight
        if not preflight.report(preflight.preflight(home, own.network, machine(serves(argv), l1_net=args.l1 == "network"), choice)):
            sys.exit("sidewinder: not starting. Fix the lines marked FAIL, or pass --no-check to try anyway.")
    if "refusal" in choice:
        sys.exit("sidewinder: " + choice["refusal"])
    os.makedirs(home, exist_ok=True)
    held = lock(home)
    claim_network(own.network, home)
    if own.checkpoint:
        keep_root(home, own.checkpoint)
    if not snapshot:
        args.genesis = own.genesis or genesis_file(own.network, home)
    if args.engine_listen and not args.engine_jwt:
        args.engine_jwt = jwt_file(home)
    if "path" in choice:
        driver = choice["path"]
        sys.stdout.write("using the packed %s binary of commit %s (%s)\n" % (choice["level"], choice["commit"], choice["why"]))
    else:
        driver = choice.get("given") or build(run, own.work, own.target_cpu)
    raise_open_files()
    try:
        command, anchor, header = run.plan(args, driver)
    except OSError as error:
        sys.exit("sidewinder: cannot reach %s (%s). A snapshot's first start asks a Base RPC for the hash of its block; pass one with --rpc URL." % (args.rpc, error))
    log = Log(own.log or os.path.join(home, "sidewinder.log"))
    sys.stdout.write("starting %s in %s. Everything the node prints goes to %s\n" % (own.network, home, log.path))
    sys.stdout.flush()
    import status
    view_of = lambda: Raw() if own.raw else (status.ReadableEngine if args.engine_listen else status.Readable)(own.status_every)
    code = supervise(command, log, view_of(), sys.stdout, None if own.once else lambda: (run.plan(args, driver)[0], view_of()))
    log.close()
    held.close()
    return code


def command_check(argv):
    import preflight
    parser = argparse.ArgumentParser(prog="sidewinder check", allow_abbrev=False)
    parser.add_argument("--datadir", default=".")
    parser.add_argument("--network", default="base-mainnet", choices=NETWORKS)
    parser.add_argument("--with-l1", action="store_true")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--target-cpu", default=os.environ.get("SW_TARGET_CPU", "native"))
    args = parser.parse_args(argv)
    choice = binary_choice(args.build, args.target_cpu)
    place = os.path.expanduser(args.datadir)
    import l1_launch
    if not args.with_l1:
        given = l1_launch.machine(args.network, place) if args.network in l1_launch.NETWORKS else machine()
        return 0 if preflight.report(preflight.preflight(place, args.network, given, choice)) else 1
    if args.network not in l1_launch.L1_OF:
        sys.exit("sidewinder: --with-l1 needs --network base-mainnet or base-sepolia")
    good = True
    share = lambda which: lambda memory: l1_launch.shares(memory)[which]
    l1, homes = l1_launch.L1_OF[args.network], l1_launch.homes(args.datadir, args.network)
    for network, home, given in ((args.network, homes[0], machine(False, share(0))), (l1, homes[1], l1_launch.machine(l1, homes[1], "", share(1)))):
        print("%s, with its share of this machine's memory:" % network)
        good &= preflight.report(preflight.preflight(home, network, given, choice))
    return 0 if good else 1


def command_tool(script, argv):
    refuse_platform()
    if not os.path.exists(os.path.join(root, "tools", *script)):
        import packed
        sys.exit("sidewinder: import and frontier are built from source and this packed release holds only the node; %s" % packed.SOURCE_HINT)
    return subprocess.call([sys.executable, "-I", os.path.join(root, "tools", *script)] + argv)


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    name, rest = argv[0], argv[1:]
    if name == "run":
        return command_run(rest)
    if name == "check":
        return command_check(rest)
    if name == "build":
        return command_run(["--build-only"] + rest)
    if name == "import":
        return command_tool(("import", "run.py"), rest)
    if name == "frontier":
        return command_tool(("rootd", "run.py"), ["frontier"] + rest)
    sys.stderr.write("sidewinder: unknown command %s\n\n%s\n" % (name, USAGE))
    return 2
