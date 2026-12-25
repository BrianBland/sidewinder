import argparse
import os
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time

import launch

NETWORKS = ("ethereum", "sepolia", "hoodi")
L1_OF = {"base-mainnet": "ethereum", "base-sepolia": "sepolia"}
PORTS = {"rpc": 18545, "beacon": 15052, "p2p": 30303, "gossip": 9000}
PORTS_TRIED = 200
PEERS = 50
TRIE_MB = {"ethereum": 6000, "sepolia": 2500, "hoodi": 900}
QUICK_SECONDS = 60
MOST_QUICK_ENDS = 5
LONGEST_REST = 60
GIGABYTE = 1 << 30


def shares(memory):
    l1 = launch.clamp(memory * 2 // 5, 0, 48 * GIGABYTE)
    return memory - l1, l1


def has_state(home):
    return os.path.exists(os.path.join(home, "anchor"))


def trie_mb(network, home):
    if not has_state(home):
        return TRIE_MB[network]
    held = [os.path.join(home, name) for name in ("head.fpages", "head.fpages1", "roots.frontier")]
    return (max([os.path.getsize(path) for path in held if os.path.exists(path)], default=0) >> 20) + 1


def machine(network, home, genesis="", share=None):
    return launch.machine(True, share, launch.LEAST_TRIE_MB if genesis else trie_mb(network, home), True)


def is_free(host, port, kinds=(socket.SOCK_STREAM,)):
    for kind in kinds:
        with socket.socket(socket.AF_INET, kind) as probe:
            try:
                probe.bind((host, port))
            except OSError:
                return False
    return True


def free_port(name, host, taken, kinds=(socket.SOCK_STREAM,)):
    first = PORTS[name]
    for port in range(first, first + PORTS_TRIED):
        if port not in taken and is_free(host, port, kinds):
            taken.add(port)
            return port
    sys.exit("sidewinder: no free port from %d on for the %s side of the Ethereum node" % (first, name))


def parser():
    own = argparse.ArgumentParser(prog="sidewinder run --network ethereum", allow_abbrev=False, add_help=False)
    own.add_argument("--checkpoint", default="")
    own.add_argument("--rpc-listen", default="")
    own.add_argument("--rpc-cors", default="")
    own.add_argument("--engine-listen", default="")
    own.add_argument("--engine-jwt", default="")
    own.add_argument("--beacon-listen", default="")
    own.add_argument("--metrics", default="")
    own.add_argument("--peers", type=int, default=PEERS)
    own.add_argument("--p2p-port", type=int, default=0)
    own.add_argument("--beacon-port", type=int, default=0)
    own.add_argument("--blob-gb", type=int, default=0)
    own.add_argument("--all-blobs", action="store_true")
    return own


def jwt_file(home):
    path = os.path.join(home, "jwt.hex")
    if not os.path.exists(path):
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    return path


def command(driver, network, home, genesis, asked, rest, machine):
    sizes, taken = machine["sizes"], set()
    both = (socket.SOCK_STREAM, socket.SOCK_DGRAM)
    words = [
        driver, "ethereum", "--network", network, "--datadir", home,
        "--pool-gb", sizes["pool_gb"], "--arena-gb", sizes["arena_gb"], "--value-mb", sizes["value_mb"], "--sieve-mb", sizes["sieve_mb"],
        "--jit", 16, "--jit-mb", sizes["jit_mb"], "--root-memo-mb", sizes["memo_mb"], "--root-lanes", sizes["root_lanes"],
        "--parallel", launch.clamp(machine["cores"] // 2, 2, 16), "--rpc-workers", sizes["rpc_workers"], "--rpc-max-response-mb", sizes["rpc_answer_mb"],
        "--rpc-history-mb", sizes["rpc_history_mb"], "--rpc-history-gb", sizes["rpc_history_gb"], "--state-history-gb", sizes["state_history_gb"], "--proof-history-gb", sizes["proof_history_gb"],
        "--txpool-mb", sizes["txpool_mb"], "--txpool-blob-mb", sizes["txpool_blob_mb"],
        "--memory-mb", machine["memory"] >> 20, "--state-trie-mb", sizes["trie_mb"], "--peers", asked.peers,
        "--p2p-port", asked.p2p_port or free_port("p2p", "0.0.0.0", taken, both),
        "--beacon-port", asked.beacon_port or free_port("gossip", "0.0.0.0", taken, both),
    ]
    if genesis:
        words += ["--genesis", genesis]
    if asked.checkpoint:
        words += ["--checkpoint", asked.checkpoint]
    listen = asked.rpc_listen
    if not listen:
        listen = "127.0.0.1:%d" % free_port("rpc", "127.0.0.1", taken)
    for flag, value in (("--rpc-listen", listen), ("--rpc-cors", asked.rpc_cors), ("--beacon-listen", asked.beacon_listen), ("--metrics-listen", asked.metrics), ("--engine-listen", asked.engine_listen)):
        if value:
            words += [flag, value]
    if asked.engine_listen:
        words += ["--engine-jwt", asked.engine_jwt or jwt_file(home)]
    if asked.blob_gb:
        words += ["--blob-gb", asked.blob_gb]
    if asked.all_blobs:
        words += ["--all-blobs"]
    return [str(word) for word in words + list(rest)]


class Prefixed:
    def __init__(self, out, lock, name):
        self.out, self.lock, self.name = out, lock, name

    def write(self, text):
        with self.lock:
            for line in text.splitlines(True):
                self.out.write("%-9s %s" % (self.name, line))

    def flush(self):
        with self.lock:
            self.out.flush()


class Child:
    def __init__(self, name, command, log, view_of, out):
        self.name, self.command, self.log, self.view_of, self.out = name, command, log, view_of, out
        self.process = None
        self.interrupts = 0
        self.code = None
        self.lock = threading.Lock()
        self.rests = threading.Event()
        self.thread = threading.Thread(target=self.work, name=name, daemon=True)

    def start(self):
        self.thread.start()

    def is_alive(self):
        return self.thread.is_alive()

    def ask(self, number):
        with self.lock:
            self.interrupts += 1
            if self.process is not None and self.process.poll() is None:
                if self.interrupts == 1:
                    self.view.stopping(self.out)
                self.process.send_signal(number)
        self.rests.set()

    def drain(self, process, view):
        for line in process.stderr:
            self.log.write(line)
            view.aside(line)

    def once(self):
        with self.lock:
            if self.interrupts:
                return None
            self.view = self.view_of()
            self.process = subprocess.Popen(self.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", preexec_fn=launch.die_with_parent, start_new_session=True)
        process, view = self.process, self.view
        self.log.write("START\t%s\t%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(self.command)))
        drainer = threading.Thread(target=self.drain, args=(process, view), daemon=True)
        drainer.start()
        for line in process.stdout:
            self.log.write(line)
            view.show(line, process.pid, self.out)
        code = process.wait()
        drainer.join(5)
        process.stdout.close()
        process.stderr.close()
        self.log.write("END\t%s\tcode=%d\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), code))
        self.log.flush()
        self.code = view.ended(code, self.interrupts, self.log, self.out)
        return code

    def work(self):
        quick = 0
        while True:
            began = time.monotonic()
            code = self.once()
            if code is None or self.interrupts or code == 0:
                return
            quick = quick + 1 if time.monotonic() - began < QUICK_SECONDS else 1
            if quick >= MOST_QUICK_ENDS:
                self.out.write("ended %d times within a minute of its start, so it is not started again. The other node goes on.\n" % quick)
                self.out.flush()
                return
            rest = min(2 ** (quick - 1), LONGEST_REST)
            self.out.write("starting it again in %d s\n" % rest)
            self.out.flush()
            if self.rests.wait(rest):
                return


def supervise(l2, l1):
    signals = []

    def on_signal(number, frame):
        now = time.monotonic()
        if not signals or now - signals[-1] >= launch.ECHO_SECONDS:
            signals.append(now)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    l1.start()
    l2.start()
    ending = False
    while l1.is_alive() or l2.is_alive():
        if len(signals) > 1:
            for child in (l2, l1):
                if child.is_alive():
                    child.ask(signal.SIGKILL)
        elif signals or (l2.code == 0 and not l2.is_alive()):
            if not ending:
                ending = True
                l2.ask(signal.SIGTERM)
            if not l2.is_alive() and not l1.interrupts:
                l1.ask(signal.SIGTERM)
        time.sleep(0.05)
    return 0 if l1.code == 0 and l2.code == 0 else 1


def homes(datadir, network):
    top = os.path.abspath(os.path.expanduser(datadir))
    if os.path.exists(os.path.join(top, "network")):
        found = launch.read(os.path.join(top, "network")).strip()
        sys.exit("sidewinder: %s is the directory of one node (%s). --with-l1 keeps two directories below --datadir: name another one, or stop that node and move its directory to %s." % (top, found, os.path.join(top + "-pair", found)))
    return os.path.join(top, network), os.path.join(top, L1_OF[network])


def prepare(home, network):
    os.makedirs(home, exist_ok=True)
    held = launch.lock(home)
    launch.claim_network(network, home)
    return held


def l1_command(driver, network, home, rest, machine):
    asked, rest = parser().parse_known_args(rest)
    taken = set()
    asked.rpc_listen = asked.rpc_listen or "127.0.0.1:%d" % free_port("rpc", "127.0.0.1", taken)
    asked.beacon_listen = asked.beacon_listen or "127.0.0.1:%d" % free_port("beacon", "127.0.0.1", taken)
    return command(driver, network, home, "", asked, rest, machine), asked


def url_of(listen):
    host, _, port = listen.rpartition(":")
    return "http://%s:%s" % (host if host not in ("", "0.0.0.0", "localhost") else "127.0.0.1", port)


def l1_words(asked):
    return ["--l1", url_of(asked.rpc_listen), "--l1-beacon", url_of(asked.beacon_listen)]


def run_alone(own, rest, driver, home, log, machine):
    import status
    asked, rest = parser().parse_known_args(rest + shlex.split(own.l1_flags))
    words = command(driver, own.network, home, os.path.expanduser(own.genesis), asked, rest, machine)
    view = launch.Raw() if own.raw else status.ReadableEthereum(own.status_every)
    return launch.supervise(words, log, view, sys.stdout)


def run_pair(own, base_words, driver, home, machine, log_of):
    import status
    words, asked = l1_command(driver, L1_OF[own.network], home, shlex.split(own.l1_flags), machine)
    lock = threading.Lock()
    logs = [log_of(name) for name in ("base", "ethereum")]
    views = [lambda: launch.Raw() if own.raw else status.Readable(own.status_every), lambda: launch.Raw() if own.raw else status.ReadableEthereum(own.status_every)]
    l2 = Child("base", base_words + l1_words(asked), logs[0], views[0], Prefixed(sys.stdout, lock, "base"))
    l1 = Child("ethereum", words, logs[1], views[1], Prefixed(sys.stdout, lock, "ethereum"))
    code = supervise(l2, l1)
    for log in logs:
        log.close()
    return code
