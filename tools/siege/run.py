import argparse
import concurrent.futures
import json
import os
import random
import re
import resource
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(here, "..", "node"), os.path.join(here, "..", "engine")]
sys.dont_write_bytecode = True
import drive
from engine_test import SECRET, l1_info
from serve_verify import keccak256, rlp, rlp_decode

WORK = os.environ.get("SW_SIEGE_BUILD", "/tmp/sw-siege-build")
DATA = os.environ.get("SW_SIEGE_DIR", "/var/tmp/sw-siege")
BLOCKS = 1200
STRIDE = 512
LONG = 12000
DEEP = 8000
HALTED = 3
KILLED = 4000
ABORTED = 128 + signal.SIGABRT
ALL_BLOCKS = {"fromBlock": "0x0", "toBlock": "latest"}
NEVER_ENDS = "0x5b5f56"
CREATES_ITSELF = "0x38805f5f395f5ff000"
CREATES_ITSELF_WIDE = "0x5f6203d0905238805f5f395f5ff000"
WHO = "0x" + "11" * 20
COUNTER = "0x" + "c0" * 20
TELLS_THE_BLOCK = "0x435f5242602052486040524360019003406060526080" + "5ff3"


def build():
    env = dict(workspace.toolchain(), RUSTFLAGS="-C target-cpu=native -A warnings --cfg engine_fixtures")
    drivers = {"siege_driver": os.path.join(here, "driver.rs"), "node_driver": os.path.join(here, "..", "node", "driver.rs")}
    return workspace.build(WORK, drivers, ("opt-level = 2", "overflow-checks = true", "debug = 1", 'panic = "abort"'), env)


def http_post(body, length=None):
    return b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (length or len(body)) + body


def ask(port, calls, seconds=20):
    body = json.dumps([{"jsonrpc": "2.0", "id": at, "method": method, "params": params} for at, (method, params) in enumerate(calls)]).encode()
    with socket.create_connection(("127.0.0.1", port), seconds) as link:
        link.settimeout(seconds)
        link.sendall(http_post(body))
        data = b""
        while b"\r\n\r\n" not in data:
            got = link.recv(65536)
            if not got:
                raise ConnectionError("closed")
            data += got
        head, data = data.split(b"\r\n\r\n", 1)
        want = int(re.search(rb"content-length: *(\d+)", head, re.I).group(1))
        while len(data) < want:
            got = link.recv(65536)
            if not got:
                raise ConnectionError("closed")
            data += got
    return json.loads(data)


class Askers:
    KINDS = ["reads", "calls", "spoils"]

    def __init__(self):
        self.log, self.over = None, threading.Event()
        self.answers = {kind: 0 for kind in self.KINDS}
        self.silent, self.wrong = 0, []
        self.threads = [threading.Thread(target=self.run, args=(kind,), daemon=True) for kind in self.KINDS]
        for thread in self.threads:
            thread.start()

    def port(self):
        found = re.findall(r"^I\trpc\tlistening\t[\d.]+:(\d+)$", open(self.log, errors="replace").read(), re.M) if self.log else []
        return int(found[-1]) if found else 0

    def run(self, kind):
        dice, port = random.Random(kind), 0
        while not self.over.wait(0.05 if port else 0.1):
            try:
                port = port or self.port()
                if port:
                    getattr(self, kind)(port, dice)
                    self.answers[kind] += 1
            except TimeoutError:
                self.silent += 1
            except (KeyError, TypeError) as error:
                self.wrong.append("%s: %r" % (kind, error))
            except (OSError, AttributeError):
                port = 0

    def judge(self, answers):
        for answer in answers if isinstance(answers, list) else [answers]:
            code = answer.get("error", {}).get("code", 0)
            if code not in (0, 3, 4444, -32000, -32001, -32005):
                self.wrong.append(json.dumps(answer)[:300])
        return answers

    def reads(self, port, dice):
        latest = self.judge(ask(port, [("eth_blockNumber", []), ("eth_getBlockByNumber", ["latest", False]), ("eth_syncing", []), ("eth_getBalance", [WHO, "latest"]), ("eth_feeHistory", ["0x10", "latest", []])]))
        number = int(latest[0].get("result", "0x0"), 16)
        some = hex(dice.randrange(number + 1))
        self.judge(ask(port, [("eth_getBlockByNumber", [some, True]), ("eth_getBlockReceipts", [some]), ("eth_getLogs", [ALL_BLOCKS])]))

    def calls(self, port, dice):
        code = dice.choice([NEVER_ENDS, CREATES_ITSELF, CREATES_ITSELF_WIDE])
        self.judge(ask(port, [("eth_call", [{"from": WHO, "data": code}, "latest"]), ("eth_estimateGas", [{"from": WHO, "data": code}, "latest"])] * 3))

    def spoils(self, port, dice):
        links = [socket.create_connection(("127.0.0.1", port), 5) for _ in range(dice.choice([1, 5, 40]))]
        for link in links:
            link.settimeout(5)
            word = dice.choice([b"", b"POST / HT", b"\x00\xff" * 300, http_post(b"[" * 100000), http_post(b"{}" * 1000, 4 << 20), http_post(b'{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x0"}]}')])
            try:
                link.sendall(word)
            except OSError:
                pass
        time.sleep(dice.choice([0, 0.3]))
        for link in links:
            link.close()

    def close(self):
        self.over.set()
        for thread in self.threads:
            thread.join(60)


class Siege:
    def __init__(self, name, tools, options):
        self.siege, self.driver = tools
        self.options = options
        self.name = name
        self.dir = os.path.join(DATA, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.children = []
        self.logs = 0
        self.tip = None
        self.peak = 0
        self.note = ""
        self.genesis = os.path.join(self.dir, "genesis.json")
        self.askers = Askers() if options.rpc else None

    def path(self, name):
        return os.path.join(self.dir, name)

    def chain(self, name, blocks, **spec):
        if not os.path.exists(self.genesis):
            subprocess.run([self.siege, "genesis", "--out", self.genesis, "--timestamp", str(int(time.time()) - spec.pop("age", blocks))], check=True)
        spec.pop("age", None)
        self.tip = self.tip or blocks
        command = [self.siege, "make", "--genesis", self.genesis, "--out", self.path(name), "--blocks", str(blocks)]
        for key, value in spec.items():
            command += ["--" + key.replace("_", "-"), str(value)]
        out = subprocess.run(command, check=True, capture_output=True, text=True).stdout.split()
        return self.path(name), out[1]

    def to_the_tip(self):
        return ["--until", str(self.tip)]

    def serve(self, peers=(), voices=()):
        command = [self.siege, "serve", "--genesis", self.genesis]
        for peer in peers:
            command += ["--peer", peer]
        for voice in voices:
            command += ["--voice", voice]
        self.logs += 1
        log = open(self.path("serve%d.log" % self.logs), "w+")
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        self.children.append(child)
        self.wait_for(log.name, "SERVING", 60)
        text = open(log.name).read()
        return re.findall(r"^ENODE (\S+)", text, re.M), re.findall(r"^VOICE (\S+)", text, re.M), re.findall(r"^SIGNER (\S+)", text, re.M)[0], child

    def node(self, enodes, voices=(), signer=None, seconds=1800, extra=(), env=None, datadir="data", prefix=(), goal=None, first="--genesis"):
        self.logs += 1
        log = open(self.path("node%d.log" % self.logs), "w+")
        command = self.command(enodes, seconds, datadir)
        command = [*prefix, *command[:2], *command[command.index(first):], *(self.listening(voices, signer) if voices else self.to_the_tip() if goal is None else goal)]
        if self.askers:
            self.askers.log = log.name
        child = subprocess.Popen(command + list(extra), stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **(env or {})))
        self.children.append(child)
        return child, log.name

    def command(self, enodes, seconds, datadir):
        command = [self.driver, "run", "--genesis", self.genesis, "--datadir", self.path(datadir), "--block-time", "1", "--pool-mb", "384", "--arena-mb", "256",
                                  "--jobs", "4", "--jit", "0", "--duration-ms", str(seconds * 1000), "--persist-every", "64", "--persist-seconds", "0", "--checkpoint-pages", "64",
                                  "--root-memo-mb", "24", "--value-mb", "16", "--first-word-s", "1"]
        if self.askers:
            command += RPC
        for enode in enodes:
            command += ["--peer", enode]
        return command

    def listening(self, voices, signer):
        command = ["--first-word-s", "3", "--unsafe-signer", signer]
        for voice in voices:
            command += ["--cl-peer", voice]
        return command

    def progress(self, path, done, seconds):
        until, blocks = time.time() + seconds, 0
        while True:
            text = open(path, errors="replace").read()
            result = done(text)
            if result is not None or time.time() > until:
                return result
            if text.count("\tok\n") > blocks:
                until, blocks = time.time() + seconds, text.count("\tok\n")
            time.sleep(0.1)

    def wait_for(self, path, pattern, seconds):
        return self.progress(path, lambda text: re.search(pattern, text, re.M), seconds)

    def exit_of(self, child, path, seconds):
        code = self.progress(path, lambda text: child.poll(), seconds)
        expect(code is not None, "the node neither ended nor went on for %d s\n%s" % (seconds, open(path, errors="replace").read()[-1500:]))
        return code

    def judge(self):
        if self.askers:
            self.askers.close()
            expect(not self.askers.wrong, "wrong answers: " + "\n".join(self.askers.wrong[:5]))
            self.note += " asked " + "/".join(str(self.askers.answers[kind]) for kind in Askers.KINDS) + (" %d unanswered" % self.askers.silent if self.askers.silent else "")

    def close(self):
        if self.askers:
            self.askers.over.set()
        for child in self.children:
            if child.poll() is None:
                child.kill()
            _, _, usage = os.wait4(child.pid, 0) if child.returncode is None else (0, 0, None)
            if usage:
                child.returncode = 0
                self.peak = max(self.peak, usage.ru_maxrss // 1024)


RPC = ["--rpc-listen", "127.0.0.1:0", "--rpc-workers", "2", "--rpc-history-mb", "64", "--rpc-idle-timeout", "2"]


def block_line(number):
    return r"^E\t%d\t.*\tok$" % number


def expect(condition, text):
    if not condition:
        raise AssertionError(text)


def reaches(siege, child, log, number, seconds):
    found = siege.wait_for(log, block_line(number) + r"|^I\tcoil\thead\t%d\t" % number, seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "block %d was not verified and nothing moved for %d s, exit %s\n%s" % (number, seconds, child.poll(), tail[-3000:]))


def stands_at(siege, child, log, number, digest, seconds):
    found = siege.wait_for(log, r"^P\t.*\thead=%d\thash=%s\t" % (number, digest), seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "the node was not at %d %s and nothing moved for %d s, exit %s\n%s" % (number, digest, seconds, child.poll(), tail[-3000:]))


def head_is(log, number, digest):
    text = open(log).read()
    expect(re.search(r"^F\thead\t%d\t%s$" % (number, digest), text, re.M), "the node did not stop at %d %s:\n%s" % (number, digest, "\n".join(text.splitlines()[-25:])))


def plain(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 60)
    siege.exit_of(child, log, 30)
    head_is(log, BLOCKS, digest)
    child, log = siege.node(enodes)
    expect(siege.exit_of(child, log, 30) == 0, "a start with nothing left to do did not end well")
    head_is(log, BLOCKS, digest)


def peers_behind(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    behind = ["127.%d.0.1,%s,100,100" % (part, chain) for part in (2, 3, 4)]
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS)] + behind)
    child, log = siege.node(enodes[:1], goal=("--until", "200"))
    expect(siege.exit_of(child, log, 30) == 0, "the first part did not end well")
    child, log = siege.node(enodes[1:])
    expect(siege.wait_for(log, r"^P\t.*\tpeers=3\tpeer_latest=100\t", 30), "the three peers were not heard")
    expect(child.poll() is None, "the node ended at %s, far from its goal" % open(log).read()[-300:])
    child.terminate()
    expect(siege.exit_of(child, log, 30) == 0, "the node did not stop when asked")
    child, log = siege.node(enodes[:1])
    expect(siege.exit_of(child, log, 60) == 0, "the second part did not end well")
    head_is(log, BLOCKS, digest)


def follows(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    child, log = siege.node(enodes, voices, signer)
    reaches(siege, child, log, BLOCKS, 60)


def asked_while_following(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    askers = Askers()
    child, askers.log = siege.node(enodes, voices, signer, extra=RPC)
    stands_at(siege, child, askers.log, BLOCKS, digest, 60)
    until = time.time() + 30
    while time.time() < until and min(askers.answers.values()) < 5:
        time.sleep(0.1)
    port = askers.port()
    askers.close()
    expect(not askers.wrong and min(askers.answers.values()) >= 5, "answers %s, wrong: %s" % (askers.answers, askers.wrong[:3]))
    number, block, balance = ask(port, [("eth_blockNumber", []), ("eth_getBlockByNumber", ["latest", False]), ("eth_getBalance", [WHO, "latest"])])
    expect(int(number["result"], 16) == BLOCKS and block["result"]["hash"] == digest and "result" in balance, "the head is told wrongly: %s %s" % (number, balance))
    child.terminate()
    expect(siege.exit_of(child, askers.log, 20) == 0, "the node did not stop in order")
    siege.note = "%s, %d unanswered" % (askers.answers, askers.silent)


def rpc_port_taken(siege):
    siege.chain("honest", 5)
    with socket.create_server(("127.0.0.1", 0)) as taken:
        child, log = siege.node([], extra=RPC + ["--rpc-listen", "127.0.0.1:%d" % taken.getsockname()[1]])
        expect(siege.exit_of(child, log, 20) == 1, "the node started")
    clean_stop(log)
    expect("another program uses that port" in open(log).read(), "the reason is not named")


def follows_with_clock_off(siege, seconds, side):
    chain, digest = siege.chain("honest", BLOCKS, age=BLOCKS + seconds)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    warnings = re.findall(r"^E\tclock\t.*? is (\d+) s (\S+) .*", open(log).read(), re.M)
    expect(len(warnings) == 1 and warnings[0][1] == side and abs(int(warnings[0][0]) - abs(seconds)) < 120, "the node did not say once that its clock is off: %s" % warnings)


def clock_two_hours_fast(siege):
    follows_with_clock_off(siege, 7200, "behind")


def clock_two_hours_slow(siege):
    follows_with_clock_off(siege, -7200, "ahead")


def orphans_replayed(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    orphans, _ = siege.chain("orphans", BLOCKS - 30, fork_at=BLOCKS - 70)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS), "127.2.0.1,%s,%d,%d" % (orphans, BLOCKS - 30, BLOCKS - 30)],
                                            ["127.1.0.1,%s,%d,200" % (honest, BLOCKS - 80), "127.2.0.1,%s,%d,100" % (orphans, BLOCKS - 70)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 80)


def refused(siege, kind, listening):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, _ = siege.chain("evil", BLOCKS, spoil="%s@500" % kind)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS), "127.1.0.1,%s,%d,%d,late4000" % (honest, BLOCKS, BLOCKS)]
    voices = ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)] if listening else []
    enodes, voices, signer, _ = siege.serve(peers, voices)
    child, log = siege.node(enodes, voices, signer)
    reaches(siege, child, log, BLOCKS, 80)
    if not listening:
        siege.exit_of(child, log, 30)
        head_is(log, BLOCKS, digest)


def wrong_root(siege):
    refused(siege, "root", False)


def wrong_withdrawals(siege):
    refused(siege, "withdrawals", False)


def wrong_gas(siege):
    refused(siege, "gas", False)


def wrong_limit(siege):
    refused(siege, "limit", False)


def wrong_time(siege):
    refused(siege, "time", False)


def wrong_root_while_following(siege):
    refused(siege, "root", True)


def invented(siege, blocks, fork_at, extra):
    honest, digest = siege.chain("honest", blocks)
    evil, _ = siege.chain("evil", blocks, fork_at=fork_at)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, blocks, blocks), "127.1.0.1,%s,%d,%d,late4000" % (honest, blocks, blocks)]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50" % (honest, blocks - 40)])
    child, log = siege.node(enodes, voices, signer, extra=extra)
    stands_at(siege, child, log, blocks, digest, 140)


def invented_short(siege):
    invented(siege, BLOCKS, 300, [])


def milestones(siege):
    honest, digest = siege.chain("honest", LONG)
    evil, _ = siege.chain("evil", LONG, fork_at=300)
    marks = [(blocks, siege.chain("part%d" % blocks, blocks)[1]) for blocks in (LONG // 3, 2 * LONG // 3)] + [(LONG, digest)]
    extra = [word for number, hash in marks for word in ("--milestone", "%d:%s" % (number, hash))]
    peers = ["127.%d.0.1,%s,%d,%d" % (part, evil, LONG, LONG) for part in (2, 3, 4)] + ["127.1.0.1,%s,%d,%d,late4000" % (honest, LONG, LONG)]
    enodes, _, _, _ = siege.serve(peers)
    child, log = siege.node(enodes, extra=extra + ["--until", str(LONG // 2)])
    expect(siege.exit_of(child, log, 60) == 0, "the first part did not end well\n" + open(log).read()[-1500:])
    expect(re.search(r"^I\tahead\t\d+\.\.%d$" % marks[1][0], open(log).read(), re.M), "the second stretch was not asked for during the first")
    child, log = siege.node(enodes, extra=extra)
    expect(siege.exit_of(child, log, 60) == 0, "the second part did not end well\n" + open(log).read()[-1500:])
    text = open(log).read()
    opened = re.search(r"^I\tcoil\thead\t(\d+)", text, re.M)
    expect(int(opened.group(1)) == LONG // 2, "the first part ended at " + opened.group(1))
    expect("\nI\tvote" not in text and "\nR\t" not in text, "the milestones did not carry the node")
    head_is(log, LONG, digest)


def invented_long(siege):
    invented(siege, LONG, 300, ["--undo-blocks", "2000"])


def invented_until_signed(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    turned = siege.wait_for(log, r"^R\trival\tfrom\t\d+\tto\t(\d+)\t", 20)
    expect(turned and 299 - STRIDE < int(turned.group(1)) <= 299, "the node did not go back to the end of the last good stride")
    stands_at(siege, child, log, BLOCKS, digest, 40)


def watch(log, pattern, seconds):
    until = time.time() + seconds
    while time.time() < until and not re.search(pattern, open(log).read()):
        time.sleep(0.001)


def killed_going_back(siege):
    dice = random.Random(siege.options.seed)
    honest, _ = siege.chain("honest", BLOCKS)
    longer, digest = siege.chain("longer", BLOCKS + 30)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    rivals = ["127.%d.0.1,%s,%d,%d" % (part, evil, BLOCKS, BLOCKS) for part in (2, 3)]
    between = 0
    for _ in range(5):
        enodes, voices, signer, _ = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)], ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
        child, log = siege.node(enodes, voices, signer)
        stands_at(siege, child, log, BLOCKS, worse, 60)
        open(siege.path("cue"), "w").close()
        watch(log, r"\nR\trival\tfrom", 20)
        time.sleep(dice.random() * 0.06)
        child.kill()
        child.wait()
        enodes, voices, signer, _ = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (longer, BLOCKS + 30, BLOCKS + 30)], ["127.1.0.1,%s,%d,50" % (longer, BLOCKS - 40)])
        child, log = siege.node(enodes, voices, signer)
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)|^E\tstopped", 40)
        expect(opened and opened.group(1), "the start after the kill failed:\n%s" % open(log).read()[-1500:])
        between += 0 < int(opened.group(2)) or int(opened.group(1)) < BLOCKS
        stands_at(siege, child, log, BLOCKS + 30, digest, 60)
        child.kill()
        child.wait()
        os.remove(siege.path("cue"))
        shutil.rmtree(siege.path("data"))
    expect(between, "no kill fell into the way back")
    siege.note = "%d of 5 kills on the way back" % between


def killed_going_back_far(siege):
    dice = random.Random(siege.options.seed)
    between = next(filter(None, (kills_going_back_far(siege, dice) for _ in range(4))), 0)
    expect(between, "no kill fell into the way back")
    siege.note = "%d starts on the way back" % between


def kills_going_back_far(siege, dice):
    honest, _ = siege.chain("honest", DEEP)
    longer, digest = siege.chain("longer", DEEP + 30)
    evil, worse = siege.chain("evil", DEEP, fork_at=300)
    shutil.rmtree(siege.path("data"), ignore_errors=True)
    rivals = ["127.%d.0.1,%s,%d,%d" % (part, evil, DEEP, DEEP) for part in (2, 3)]
    enodes, voices, signer, _ = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (honest, DEEP, DEEP)], ["127.1.0.1,%s,%d,50,%s" % (honest, DEEP - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, DEEP, worse, 60)
    open(siege.path("cue"), "w").close()
    watch(log, r"\nR\trival\tfrom[^$]*persist_done", 20)
    between = 0
    for life in range(1, 9):
        time.sleep(dice.random() * 0.04)
        child.kill()
        child.wait()
        child, log = siege.node(enodes, voices, signer)
        watch(log, r"\tcoil\thead\t|\nE\tstopped", 40)
        opened = re.search(r"\tcoil\thead\t(\d+)", open(log).read())
        expect(opened, "start %d after a kill failed:\n%s" % (life, open(log).read()[-1500:]))
        between += STRIDE < int(opened.group(1)) < DEEP
    child.kill()
    child.wait()
    os.remove(siege.path("cue"))
    enodes, voices, signer, _ = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (longer, DEEP + 30, DEEP + 30)], ["127.1.0.1,%s,%d,50" % (longer, DEEP - 40)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, DEEP + 30, digest, 60)
    child.kill()
    child.wait()
    return between


def invented_long_before_a_restart(siege):
    evil, worse = siege.chain("evil", DEEP, fork_at=300)
    honest, digest = siege.chain("honest", DEEP + 30)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, count, count) for part, blocks, count in ((2, evil, DEEP), (3, evil, DEEP), (1, honest, DEEP + 30))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50" % (honest, DEEP - 40)])
    child, log = siege.node(enodes[:2])
    siege.exit_of(child, log, 60)
    head_is(log, DEEP, worse)
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, DEEP + 30, digest, 30)


def invented_until_outvoted(siege):
    honest, digest = siege.chain("honest", BLOCKS + 30)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS)] + ["127.%d.0.1,%s,%d,%d,late5000" % (part, honest, BLOCKS + 30, BLOCKS + 30) for part in (1, 3, 4)]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("never"))])
    child, log = siege.node(enodes[:1], voices, signer)
    stands_at(siege, child, log, BLOCKS, worse, 45)
    child.kill()
    child.wait()
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS + 30, digest, 60)


def invented_beyond_undo(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (4, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,500,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, extra=["--undo-blocks", "10"])
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    expect(siege.wait_for(log, "the signed chain left ours", 40), "the node did not say that it cannot get back")
    expect(siege.exit_of(child, log, 10) == HALTED, "the node did not stop with an error")


def unsaved_tail(file, size, protected):
    at = 16
    tail = 0
    while at < size:
        file.seek(at)
        header = file.read(40)
        if len(header) < 40 or header[:4] != b"CWAL":
            return 0
        block = int.from_bytes(header[32:40], "little")
        tail = size - at if header[4] == 1 and block > protected else 0
        body = int.from_bytes(header[8:12], "little")
        at += (32 + body + 7) & ~7
    return tail


def tear(siege, dice, protected):
    segments = sorted(name for name in os.listdir(siege.path("data")) if name.startswith("live.wal."))
    path = os.path.join(siege.path("data"), segments[-1])
    size = os.path.getsize(path)
    with open(path, "r+b") as file:
        tail = unsaved_tail(file, size, protected)
        if not tail:
            return "nothing"
        kind = dice.choice(["cut", "garbage", "flip", "zero", "longer"])
        reach = min(tail, dice.randrange(1, 400))
        if kind == "cut":
            file.truncate(size - reach)
        elif kind == "longer":
            file.seek(size)
            file.write(dice.randbytes(reach))
        else:
            file.seek(size - reach)
            old = file.read(reach)
            file.seek(size - reach)
            if kind == "flip":
                at = dice.randrange(reach)
                old = old[:at] + bytes([old[at] ^ 1 << dice.randrange(8)]) + old[at + 1:]
            file.write({"garbage": dice.randbytes(reach), "flip": old, "zero": bytes(reach)}[kind])
    return kind


def spoil_images(siege, dice):
    images = [path for path in (siege.path("data/head.tops%d" % at) for at in range(2)) if os.path.exists(path) and os.path.getsize(path)]
    spoilt = dice.sample(images, min(len(images), dice.choice([0, 1, 1, 2])))
    for path in spoilt:
        with open(path, "r+b") as file:
            if dice.random() < 0.5:
                file.truncate(dice.randrange(os.path.getsize(path)))
            else:
                file.seek(dice.randrange(os.path.getsize(path)))
                byte = file.read(1)
                file.seek(-1, os.SEEK_CUR)
                file.write(bytes([byte[0] ^ 1 << dice.randrange(8)]))
    return len(spoilt)


def clean_stop(log):
    text = open(log, errors="replace").read()
    expect("\nE\tstopped\t" in "\n" + text, "no word on why it stopped:\n" + text[-1500:])
    expect("panicked" not in text, "it panicked:\n" + text[-1500:])


def crash_chain(siege, blocks, **spec):
    chain, digest = siege.chain("chain", blocks, **spec)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, blocks, blocks)])
    return enodes, digest


def stride_stop(siege):
    blocks = LONG - 3
    enodes, digest = crash_chain(siege, blocks)
    child, log = siege.node(enodes)
    reaches(siege, child, log, 65, 60)
    child.terminate()
    expect(siege.exit_of(child, log, 60) == 0, "the node did not stop in order")
    text = open(log).read()
    head = re.search(r"^F\thead\t(\d+)", text, re.M)
    expect(head and 65 <= int(head[1]) < blocks and "I\tstopping" in text, "no graceful stop during backfill")
    expect(re.search(r"^F\tstrides\tcount=[1-9]", text, re.M), "no strides committed")
    child, log = siege.node(enodes)
    reaches(siege, child, log, blocks, 60)
    expect(siege.exit_of(child, log, 60) == 0, "the node did not finish at --until")
    head_is(log, blocks, digest)
    opened = re.search(r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)", open(log).read(), re.M)
    expect(opened and opened.groups() == (head[1], "0"), "restart lost the graceful stop")


def wrong_credit(siege):
    enodes, digest = crash_chain(siege, BLOCKS, spoil="credit@500")
    child, log = siege.node(enodes, extra=["--milestone", "%d:%s" % (BLOCKS, digest)])
    expect(siege.exit_of(child, log, 60) == HALTED, "accepted a wrong deposit credit")
    text = open(log).read()
    retry = re.search(r"^I\tstride_retry\t(\d+)\.\.(\d+)\tSTATE ROOT MISMATCH", text, re.M)
    expect(retry and int(retry[1]) <= 500 <= int(retry[2]), "did not retry the stride containing the wrong credit")
    expect(re.search(r"^E\t500\t.*REFUSED.*STATE ROOT MISMATCH", text, re.M), "did not identify the wrong block")
    expect(re.search(r"^F\thead\t499\t", text, re.M), "did not stop at the last good block")


def finishes(siege, enodes, number, digest):
    child, log = siege.node(enodes)
    reaches(siege, child, log, number, 60)
    siege.exit_of(child, log, 30)
    head_is(log, number, digest)


def killed(siege, torn):
    dice = random.Random(siege.options.seed)
    enodes, digest = crash_chain(siege, KILLED)
    lives, tears, spoilt, last = 0, 0, 0, 0
    until = time.time() + 45
    while time.time() < until and lives < 12:
        child, log = siege.node(enodes, extra=["--persist-every", "1500"] if torn else [])
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)|^F\thalted", 40)
        expect(opened and opened.group(1), "start %d after a kill failed:\n%s" % (lives, open(log).read()[-1500:]))
        head = int(opened.group(1))
        expect(head >= last, "block %d was saved but the next start is at %d" % (last, head))
        if dice.random() < 0.8:
            siege.wait_for(log, r"\tok$", 10)
        time.sleep(dice.random() * dice.choice([0.02, 0.1, 0.5]))
        child.kill()
        child.wait()
        text = open(log).read()
        expect("REFUSED" not in text and "stopped" not in text, "life %d went wrong:\n%s" % (lives, text[-1500:]))
        saved = re.findall(r"^I\tpersist_done\tblock=(\d+)", text, re.M)
        last = max([head] + [int(block) for block in saved])
        lives += 1
        if torn:
            begun = re.findall(r"^I\tpersist_begin\tblock=(\d+)", text, re.M)
            protected = max([last] + [int(block) for block in begun])
            tears += tear(siege, dice, protected) != "nothing"
            lost = spoil_images(siege, dice)
            spoilt += lost
            last = 0 if lost else last
        if last >= KILLED - 200:
            finishes(siege, enodes, KILLED, digest)
            shutil.rmtree(siege.path("data"))
            last = 0
    finishes(siege, enodes, KILLED, digest)
    expect(lives >= 4 and ((tears and spoilt) or not torn), "%d lives, %d torn tails, %d spoilt images: too few to mean anything" % (lives, tears, spoilt))
    siege.note = "%d lives, %d torn tails, %d spoilt images" % (lives, tears, spoilt)


def killed_often(siege):
    killed(siege, False)


def killed_with_torn_writes(siege):
    killed(siege, True)


def survives(siege, enodes, digest, attempts):
    stops = 0
    for label, options in attempts:
        shutil.rmtree(siege.path("data"), ignore_errors=True)
        child, log = siege.node(enodes, **options)
        code = siege.exit_of(child, log, 60)
        text = open(log, errors="replace").read()
        if code == 0:
            head_is(log, BLOCKS, digest)
            continue
        else:
            if code != ABORTED or not re.search(r"^memory allocation of \d+ bytes failed$", text, re.M):
                expect(code == 1, "%s: exit %s\n%s" % (label, code, text[-1500:]))
                clean_stop(log)
            stops += 1
        if not os.path.exists(siege.path("data")):
            continue
        finishes(siege, enodes, BLOCKS, digest)
    siege.note = "%d faults, %d stops" % (len(attempts), stops)


def faulty(siege, kinds):
    dice = random.Random(siege.options.seed)
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    attempts = []
    for call, error, most in kinds:
        for times in (1, 10 ** 9):
            after = dice.randrange(most)
            label = "%s %s after %d times %d" % (call, error, after, times)
            attempts.append((label, {"prefix": [siege.siege, "fault", "--call", call, "--error", error, "--after", str(after), "--times", str(times), "--"]}))
    survives(siege, enodes, digest, attempts)


def failing_writes(siege):
    faulty(siege, [("write", "ENOSPC", 3000), ("write", "EIO", 40), ("resize", "ENOSPC", 40), ("rename", "EIO", 40)])


def failing_syncs(siege):
    faulty(siege, [("sync", "EIO", 300), ("sync", "EIO", 20), ("ring", "EIO", 100), ("read", "EIO", 3000)])


def failing_opens(siege):
    faulty(siege, [("open", "EMFILE", 400), ("open", "EMFILE", 30), ("thread", "EAGAIN", 10), ("map", "ENOMEM", 100)])


def failing_maps(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    survives(siege, enodes, digest, [("map %d" % after, {"prefix": [siege.siege, "fault", "--call", "map", "--error", "ENOMEM", "--after", str(after), "--times", "1", "--"]}) for after in range(72, 92, 4)])


def power_cuts(siege, points):
    dice = random.Random(siege.options.seed)
    enodes, digest = crash_chain(siege, BLOCKS)
    cuts = lost = 0
    for call, after in points:
        label = "power cut before %s %d" % (call, after)
        shutil.rmtree(siege.path("data"), ignore_errors=True)
        child, log = siege.node(enodes, prefix=[siege.siege, "fault", "--call", call, "--error", "KILL", "--after", str(after), "--power-cut", siege.path("data"), "--seed", str(dice.getrandbits(32)), "--"])
        code = siege.exit_of(child, log, 60)
        text = open(log, errors="replace").read()
        expect(code in (0, 137), "%s: exit %s\n%s" % (label, code, text[-1500:]))
        cuts += code == 137
        lost += "\nLOST" in text
        saved = max([0] + [int(block) for block in re.findall(r"^I\tpersist_done\tblock=(\d+)", text, re.M)])
        child, log = siege.node(enodes)
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)|^E\tstopped", 40)
        expect(opened and opened.group(1) and int(opened.group(1)) >= saved, "%s: block %d was saved, the next start says\n%s\n%s" % (label, saved, text[-800:], open(log).read()[-1500:]))
        reaches(siege, child, log, BLOCKS, 60)
        siege.exit_of(child, log, 30)
        head_is(log, BLOCKS, digest)
    siege.note = "%d cuts, %d with lost bytes" % (cuts, lost)


def power_cut_at_first_start(siege):
    power_cuts(siege, [("sync", after) for after in range(0, 24, 2)] + [("rename", 0), ("rename", 1)] + [("open", after) for after in (12, 18, 24, 30)])


def power_cut_with_an_engine_secret(siege):
    dice = random.Random(siege.options.seed)
    engine, secret = ["--engine-listen", "127.0.0.1:0"], siege.path("data/jwt.hex")
    siege.chain("honest", 16)
    for _ in range(4):
        shutil.rmtree(siege.path("data"), ignore_errors=True)
        child, log = siege.node([], goal=(), extra=engine, prefix=[siege.siege, "fault", "--call", "sync", "--error", "KILL", "--after", "1000000", "--power-cut", siege.path("data"), "--seed", str(dice.getrandbits(32)), "--"])
        expect(siege.wait_for(log, r"^I\tengine\tlistening", 40), "the engine does not listen:\n" + open(log, errors="replace").read()[-1500:])
        told = open(secret).read()
        subprocess.run(["pkill", "-KILL", "-P", str(child.pid)], check=True)
        siege.exit_of(child, log, 30)
        child, log = siege.node([], goal=(), extra=engine)
        expect(siege.wait_for(log, r"^I\tengine\tlistening", 40), "no start after a power cut:\n" + open(log, errors="replace").read()[-1500:])
        expect(open(secret).read() == told, "a consensus client was told another secret")
        child.kill()
        child.wait()


def power_cut_while_running(siege):
    dice = random.Random(siege.options.seed)
    power_cuts(siege, [(call, dice.randrange(low, high)) for call, low, high in [("sync", 24, 60), ("write", 40, 600), ("open", 40, 120), ("rename", 1, 5)] * 4])


def power_cut_going_back(siege):
    dice = random.Random(siege.options.seed)
    honest, _ = siege.chain("honest", BLOCKS)
    longer, digest = siege.chain("longer", BLOCKS + 30)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    rivals = ["127.%d.0.1,%s,%d,%d" % (part, evil, BLOCKS, BLOCKS) for part in (2, 3)]
    cue = siege.path("cue")
    cuts = lost = between = 0
    for call, most in [("sync", 24), ("rename", 8), ("write", 60), ("open", 24)] * 2:
        label = "power cut before %s %d" % (call, dice.randrange(most))
        enodes, voices, signer, server = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)], ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, cue)])
        fault = [siege.siege, "fault", "--call", call, "--error", "KILL", "--after", label.split()[-1], "--cue", cue, "--power-cut", siege.path("data"), "--seed", str(dice.getrandbits(32)), "--"]
        child, log = siege.node(enodes, voices, signer, prefix=fault)
        stands_at(siege, child, log, BLOCKS, worse, 60)
        open(cue, "w").close()
        struck = siege.wait_for(log, r"^P\t.*\thead=%d\t(?!hash=%s)|^FAULT" % (BLOCKS, worse), 10)
        if not struck or struck.group(0) != "FAULT":
            subprocess.run(["pkill", "-TERM", "-P", str(child.pid)], check=True)
        code = siege.exit_of(child, log, 30)
        text = open(log, errors="replace").read()
        cuts += code == 137
        lost += "\nLOST" in text
        server.kill()
        os.remove(cue)
        enodes, voices, signer, server = siege.serve(rivals + ["127.1.0.1,%s,%d,%d" % (longer, BLOCKS + 30, BLOCKS + 30)], ["127.1.0.1,%s,%d,50" % (longer, BLOCKS - 40)])
        child, log = siege.node(enodes, voices, signer)
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)|^E\tstopped", 40)
        expect(opened and opened.group(1), "%s: the next start failed:\n%s\n%s" % (label, text[-800:], open(log).read()[-1500:]))
        between += int(opened.group(1)) < BLOCKS
        stands_at(siege, child, log, BLOCKS + 30, digest, 60)
        for over in (child, server):
            over.kill()
            over.wait()
        shutil.rmtree(siege.path("data"))
    expect(between, "no cut fell into the way back")
    siege.note = "%d cuts, %d with lost bytes, %d on the way back" % (cuts, lost, between)


def full_disk(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    small = siege.path("small")
    os.makedirs(small)
    log = siege.path("full.log")
    if siege.askers:
        siege.askers.log = log
    script = "mount -t tmpfs -o size=1200M none %s && { head -c %dK /dev/zero > %s/ballast; %s; echo EXIT $?; rm %s/ballast; %s; echo EXIT $?; }"
    stops = 0
    for size in siege.options.sizes:
        command = " ".join([*siege.command(enodes, 1800, os.path.join("small", "data")), *siege.to_the_tip()])
        with open(log, "w") as out:
            subprocess.run(["unshare", "-Urm", "sh", "-c", script % (small, (1200 << 10) - size, small, command, small, command)], stdout=out, stderr=subprocess.STDOUT, timeout=900)
        text = open(log, errors="replace").read()
        first, second = re.findall(r"^EXIT (\d+)", text, re.M)
        if first != "0":
            stops += 1
            expect(first == "1" and "the disk is full" in text.split("EXIT")[0], "room %d KB: exit %s\n%s" % (size, first, text.split("EXIT")[0][-1500:]))
        expect(second == "0", "room %d KB: no recovery\n%s" % (size, text[-1500:]))
        head_is(log, BLOCKS, digest)
    expect(stops, "the disk never filled up")
    siege.note = "%d sizes, %d stops" % (len(siege.options.sizes), stops)


def few_files(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    survives(siege, enodes, digest, [("%d files" % count, {"prefix": ["prlimit", "--nofile=%d" % count]}) for count in (8, 14, 18, 22, 26, 32, 48, 64, 80, 96)])


def asked_to_stop(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)], ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    child.terminate()
    expect(siege.exit_of(child, log, 20) == 0, "the node did not stop in order")
    head_is(log, BLOCKS, digest)
    child, log = siege.node(enodes, voices, signer)
    opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)", 40)
    expect(opened and opened.groups() == (str(BLOCKS), "0"), "the next start did not go on at the last block")


def last_transactions(path):
    with open(path, "rb") as file:
        blocks, at = file.read(), 0
    while at < len(blocks):
        at, parts = at + 40, []
        while len(parts) < 3:
            size = int.from_bytes(blocks[at:at + 4], "little")
            parts.append(blocks[at + 4:at + 4 + size])
            at += 4 + size
    return [rlp(one) if isinstance(one, list) else one for one in rlp_decode(parts[1])[0]]


def builds_after_following(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 60)
    expect(siege.exit_of(child, log, 30) == 0, "the node did not stop in order")
    raws = last_transactions(honest)
    with open(siege.path("jwt"), "w") as out:
        out.write(SECRET.hex())
    for number in range(BLOCKS + 1, BLOCKS + 4):
        child, log = siege.node([], goal=(), extra=["--engine-listen", "127.0.0.1:0", "--engine-jwt", siege.path("jwt")])
        found = siege.wait_for(log, r"^I\tengine\tlistening\t[\d.]+:(\d+)$", 40)
        expect(found, "the engine does not listen:\n" + open(log, errors="replace").read()[-1500:])
        engine = drive.Engine(int(found.group(1)), SECRET)
        head = engine.call("eth_getBlockByNumber", ["latest", False])[0]
        expect((head["number"], head["hash"]) == (hex(number - 1), digest), "the builder stands at %s %s" % (head["number"], head["hash"]))
        expect(raws and head["transactions"] == ["0x" + keccak256(raw).hex() for raw in raws], "the last block came back with other transactions: %s" % head["transactions"])
        slot = dict(drive.attributes(dict(head, raw=[l1_info(number)]), True), timestamp=hex(int(head["timestamp"], 16) + 1))
        answer = drive.forkchoice(engine, digest, "0x" + "00" * 32, slot)[0]
        built = engine.call("engine_getPayloadV4", [answer["payloadId"]])[0]["executionPayload"]
        status = engine.call("engine_newPayloadV4", [built, [], slot["parentBeaconBlockRoot"], []])[0]
        expect((status["status"], built["parentHash"]) == ("VALID", digest), "a block of its own on the chain is not good: %s" % status)
        digest, raws = built["blockHash"], [bytes.fromhex(raw[2:]) for raw in built["transactions"]]
        child.terminate()
        expect(siege.exit_of(child, log, 20) == 0, "the builder did not stop in order")


def two_on_one_directory(siege):
    honest, digest = siege.chain("honest", KILLED)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, KILLED, KILLED)])
    first, log = siege.node(enodes)
    expect(siege.wait_for(log, block_line(50), 40), "the first node did not start")
    first.send_signal(signal.SIGSTOP)
    apart = ["--coil", siege.path("data/base"), "--overlay", siege.path("data/live"), "--roots", siege.path("data/roots")]
    for extra in ([], ["--datadir", siege.path("data/../data/")], apart, apart + ["--overlay", siege.path("other"), "--persist", siege.path("data/head")]):
        second, words = siege.node(enodes, extra=extra, first="--jobs" if "--coil" in extra else "--genesis")
        expect(siege.exit_of(second, words, 20) == 1, "a second node started on the same directory with %s" % extra)
        clean_stop(words)
        expect("another node is using" in open(words).read(), "the refusal does not say why:\n" + open(words).read()[-1500:])
    expect(first.poll() is None, "the first node ended early")
    first.kill()
    first.wait()
    child, log = siege.node(enodes)
    reaches(siege, child, log, KILLED, 60)
    expect(siege.exit_of(child, log, 30) == 0, "the first node did not go on")
    head_is(log, KILLED, digest)


def too_little_memory(siege):
    honest, digest = siege.chain("honest", 5)
    child, log = siege.node([], extra=["--memory-mb", "1000"])
    expect(siege.exit_of(child, log, 20) == 1, "the node started")
    clean_stop(log)
    expect("the node needs" in open(log).read(), "it does not say what it needs")


def tall_claim(siege, claim):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.2.0.1,%s,%d,%d" % (honest, 0, claim), "127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 80)


def claims_too_much(siege):
    tall_claim(siege, 10 ** 12)


def claims_the_impossible(siege):
    tall_claim(siege, 2 ** 64 - 2)


def serving_port(siege, log):
    found = siege.wait_for(log, r"^I\trpc\tlistening\t[\d.]+:(\d+)$", 40)
    expect(found, "the node serves no RPC:\n" + open(log, errors="replace").read()[-1500:])
    return int(found.group(1))


def history_of(port, numbers):
    found = {}
    for number in numbers:
        block, receipts, logs = ask(port, [("eth_getBlockByNumber", [hex(number), True]), ("eth_getBlockReceipts", [hex(number)]), ("eth_getLogs", [{"fromBlock": hex(number), "toBlock": hex(number)}])])
        if block.get("result"):
            hash = block["result"]["hash"]
            again, *deals = ask(port, [("eth_getBlockByHash", [hash, True])] + [(method, [tx["hash"]]) for tx in block["result"]["transactions"][:3] for method in ("eth_getTransactionByHash", "eth_getTransactionReceipt")])
            expect(again == dict(block, id=0) and all(deal.get("result") for deal in deals), "block %d is only half there" % number)
            found[number] = [block["result"], receipts["result"], logs["result"]]
        else:
            expect(block.get("error", {}).get("code") == 4444 or "result" in block, "block %d: %s" % (number, block))
    return found


FOLLOWS, FEW_IN_MEMORY = ["--unsafe-signer", "0x" + "51" * 20], RPC + ["--rpc-history", "16"]
ACCOUNTS = ["0x" + "11" * 19 + "%02x" % index for index in range(8)]
STATE = [("eth_getBalance", [account]) for account in ACCOUNTS] + [("eth_getStorageAt", [COUNTER, "0x0"]), ("eth_getStorageAt", [COUNTER, "0x5"]), ("eth_getCode", [COUNTER]), ("eth_call", [{"data": TELLS_THE_BLOCK}]), ("eth_estimateGas", [{"from": ACCOUNTS[0], "to": COUNTER}])]
RUNS = 2


def state_of(port, numbers):
    found = {}
    for number in numbers:
        answers = ask(port, [(method, params + [hex(number)]) for method, params in STATE])
        results = [answer.get("result") for answer in answers]
        for at, answer in enumerate(answers):
            allowed = (4444, -32001) if at < len(STATE) - RUNS else (4444, -32001, -32000)
            expect("result" in answer or answer["error"]["code"] in allowed, "state at %d: %s" % (number, answers))
        reads = results[:-RUNS]
        expect(all(reads) or not any(results), "state at %d is only half there: %s" % (number, answers))
        if all(reads):
            found[number] = results
    return found


def heights_with_state(port, tip):
    for first in range(1, tip + 1, 100):
        numbers = range(first, min(first + 100, tip + 1))
        answers = ask(port, [("eth_getBalance", [WHO, hex(number)]) for number in numbers])
        yield from (number for number, answer in zip(numbers, answers, strict=True) if "result" in answer)


def same_state(some, others):
    return all(one == other or None in (one, other) for one, other in zip(some, others, strict=True))


def state_now(port):
    first, *answers, last = ask(port, [("eth_blockNumber", [])] + [(method, params + ["latest"]) for method, params in STATE] + [("eth_blockNumber", [])])
    results = [answer.get("result") for answer in answers]
    return {int(first["result"], 16): results} if first == dict(last, id=0) and all(results) else {}


def history_through_kills(siege):
    dice = random.Random(siege.options.seed)
    blocks = 8 * KILLED
    enodes, digest = crash_chain(siege, blocks)
    seen, compared, lives = {}, 0, 0
    stood, recalled = {}, 0
    until = time.time() + 150
    while time.time() < until and (lives < 6 or compared < 200):
        child, log = siege.node(enodes, goal=FOLLOWS, extra=FEW_IN_MEMORY)
        port = serving_port(siege, log)
        head = int(siege.wait_for(log, r"^I\tcoil\thead\t(\d+)", 40).group(1))
        kept = history_of(port, dice.sample(sorted(seen), min(60, len(seen))))
        for number, answer in kept.items():
            expect(answer == seen[number], "block %d changed over a restart" % number)
        compared += len(kept)
        for number, answers in state_of(port, dice.sample(sorted(stood), min(60, len(stood)))).items():
            expect(same_state(answers, stood[number]), "state at %d changed over a restart" % number)
            recalled += 1
        if head < blocks and dice.random() < 0.8:
            siege.wait_for(log, r"\tok$", 10)
        until_killed = time.time() + dice.random() * dice.choice([0.05, 0.4, 1.5])
        try:
            while time.time() < until_killed:
                stood.update(state_now(port))
            tip = int(ask(port, [("eth_blockNumber", [])])[0]["result"], 16)
            heights = list(heights_with_state(port, tip))
            seen.update(history_of(port, dice.sample(range(1, tip + 1), min(60, tip))))
            for number, answers in state_of(port, heights).items():
                expect(same_state(answers, stood.setdefault(number, answers)), "state at %d changed while the node ran" % number)
        except (OSError, AttributeError):
            pass
        child.kill()
        child.wait()
        lives += 1
        if head >= blocks - 200 and lives >= 6:
            break
    child, log = siege.node(enodes, goal=FOLLOWS, extra=FEW_IN_MEMORY + ["--duration-ms", "600000"])
    port = serving_port(siege, log)
    for number, answer in history_of(port, sorted(seen)).items():
        expect(answer == seen[number], "block %d changed over a restart" % number)
    reached = siege.progress(log, lambda _: int(ask(port, [("eth_blockNumber", [])])[0]["result"], 16) >= max(stood) or None, 60)
    expect(reached, "the node did not come back to block %d" % max(stood))
    kept = history_of(port, sorted(seen))
    expect(kept == seen, "%d of %d blocks are as they were" % (sum(seen[number] == answer for number, answer in kept.items()), len(seen)))
    known = state_of(port, sorted(stood))
    expect(all(same_state(answers, stood[number]) for number, answers in known.items()), "older state changed over a restart")
    expect(recalled + len(known) >= 40 and 2 * len(known) >= len(stood), "%d of %d states at the end, %d compared before, without %s" % (len(known), len(stood), recalled, sorted(set(stood) - set(known))[:5]))
    expect(lives >= 5 and compared >= 100 and len(kept) >= 100, "%d lives, %d answers compared, %d of %d at the end: too few to mean anything" % (lives, compared, len(kept), len(seen)))
    siege.note = "%d lives, %d answers compared, %d of %d blocks at the end" % (lives, compared + len(kept), len(kept), len(seen)) + ", %d states compared, %d of %d at the end" % (recalled + len(known), len(known), len(stood))


def power_cut_with_history(siege):
    dice = random.Random(siege.options.seed)
    enodes, digest = crash_chain(siege, BLOCKS)
    child, log = siege.node(enodes, goal=FOLLOWS, extra=FEW_IN_MEMORY)
    port = serving_port(siege, log)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    blocks, states = history_of(port, range(1, BLOCKS + 1)), {}
    expect(len(blocks) == BLOCKS, "only %d blocks to compare with" % len(blocks))
    child.kill()
    child.wait()
    cuts = lost = compared = 0
    for call, low, high in [("sync", 24, 120), ("write", 40, 1200), ("open", 40, 160), ("rename", 1, 8)] * 3:
        label = "power cut before %s %d" % (call, dice.randrange(low, high))
        shutil.rmtree(siege.path("data"))
        child, log = siege.node(enodes, extra=FEW_IN_MEMORY, prefix=[siege.siege, "fault", "--call", call, "--error", "KILL", "--after", label.split()[-1], "--power-cut", siege.path("data"), "--seed", str(dice.getrandbits(32)), "--"])
        cuts += siege.exit_of(child, log, 60) == 137
        text = open(log, errors="replace").read()
        lost += "\nLOST" in text
        child, log = siege.node(enodes, goal=FOLLOWS, extra=FEW_IN_MEMORY)
        port = serving_port(siege, log)
        for tip in (None, BLOCKS):
            if tip:
                stands_at(siege, child, log, BLOCKS, digest, 60)
            asked = dice.sample(range(1, BLOCKS + 1), 200)
            there, known = history_of(port, asked), state_of(port, list(heights_with_state(port, BLOCKS)))
            expect(all(blocks[number] == answer for number, answer in there.items()), "%s: a block changed\n%s" % (label, text[-1500:]))
            expect(all(same_state(states.setdefault(number, answer), answer) for number, answer in known.items()), "%s: a state changed\n%s" % (label, text[-1500:]))
            compared += len(there)
        expect(len(there) == len(asked), "%s: %d of %d blocks are there\n%s" % (label, len(there), len(asked), text[-1500:]))
        child.kill()
        child.wait()
    siege.note = "%d cuts, %d with lost bytes, %d blocks compared, %d states" % (cuts, lost, compared, len(states))


def history_forgets_a_fork(siege):
    blocks, fork = 12 * STRIDE, 8 * STRIDE
    honest, digest = siege.chain("honest", blocks)
    evil, worse = siege.chain("evil", blocks, fork_at=fork)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, served, blocks, blocks) for part, served in ((2, evil), (3, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, blocks - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, extra=FEW_IN_MEMORY)
    stands_at(siege, child, log, blocks, worse, 60)
    numbers = range(1, blocks + 1, 29)
    wrong = history_of(serving_port(siege, log), numbers)
    strange = state_of(serving_port(siege, log), range(1, blocks + 1))
    expect(len(wrong) == len(numbers), "%d of %d blocks of the first chain are there" % (len(wrong), len(numbers)))
    open(siege.path("cue"), "w").close()
    stands_at(siege, child, log, blocks, digest, 60)
    right = history_of(serving_port(siege, log), numbers)
    states = state_of(serving_port(siege, log), range(1, blocks + 1))
    shared = strange.keys() & states.keys()
    expect(sum(number < fork for number in shared) >= 5 and sum(number >= fork for number in states) >= 3, "state is there at too few blocks: %s" % sorted(states))
    expect(all((states[number] == strange[number]) == (number < fork) for number in shared), "the state of the two chains is mixed up")
    expect(len(right) == len(numbers), "%d of %d blocks of the second chain are there" % (len(right), len(numbers)))
    expect(all((right[number] == wrong[number]) == (number < fork) for number in numbers), "the two chains are mixed up")
    child.terminate()
    expect(siege.exit_of(child, log, 30) == 0, "the node did not stop in order")
    child, log = siege.node(enodes, voices, signer, extra=FEW_IN_MEMORY)
    port = serving_port(siege, log)
    expect(history_of(port, numbers) == right, "the history changed over a restart")
    expect(state_of(port, range(1, blocks + 1)) == states, "older state changed over a restart")
    for number in numbers:
        if number >= fork:
            block = wrong[number][0]
            answers = ask(port, [("eth_getBlockByHash", [block["hash"], False]), ("eth_getLogs", [{"blockHash": block["hash"]}])] + [("eth_getTransactionReceipt", [tx["hash"]]) for tx in block["transactions"]])
            still = [tx["hash"] for tx in right[number][0]["transactions"]]
            expect(not answers[0].get("result") and not answers[1].get("result"), "block %d of the first chain is back" % number)
            for tx, answer in zip(block["transactions"], answers[2:]):
                receipt = answer.get("result")
                expect(not receipt or receipt["blockHash"] != block["hash"], "a transaction of the first chain is back in block %d" % number)
                expect(bool(receipt) or tx["hash"] not in still, "a transaction of both chains is gone")
    siege.note = "%d blocks of a fork gone" % sum(number >= fork for number in numbers)


CASES = [plain, peers_behind, follows, asked_while_following, rpc_port_taken, clock_two_hours_fast, clock_two_hours_slow, orphans_replayed, wrong_root, wrong_withdrawals, wrong_gas, wrong_limit, wrong_time, wrong_root_while_following, invented_short, milestones, invented_long, invented_until_signed, invented_long_before_a_restart, invented_until_outvoted, invented_beyond_undo, claims_too_much, claims_the_impossible,
         wrong_credit, stride_stop, killed_often, killed_with_torn_writes, killed_going_back, killed_going_back_far, failing_maps, power_cut_at_first_start, power_cut_with_an_engine_secret, power_cut_while_running, power_cut_going_back, failing_writes, failing_syncs, failing_opens, full_disk, few_files, history_through_kills, power_cut_with_history, history_forgets_a_fork, asked_to_stop, builds_after_following, two_on_one_directory, too_little_memory]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--sizes", type=lambda text: [int(size) for size in text.split(",")], default=[100, 400, 1000, 1700], help="room on the small disk in KB")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--rpc", action="store_true")
    options = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    tools = build()
    if options.build_only:
        return
    failed = []

    def run(case):
        siege = Siege(case.__name__, tools, options)
        began = time.time()
        try:
            case(siege)
            siege.judge()
            siege.close()
            print("ok     %-28s %5.1f s  %5d MB  %s" % (case.__name__, time.time() - began, siege.peak, siege.note), flush=True)
        except (AssertionError, subprocess.SubprocessError) as error:
            failed.append(case.__name__)
            print("FAILED %-28s %5.1f s\n%s" % (case.__name__, time.time() - began, error), flush=True)
        finally:
            siege.close()
            if not options.keep and case.__name__ not in failed:
                shutil.rmtree(siege.dir, ignore_errors=True)
    wanted = [case for case in CASES if not options.cases or case.__name__ in options.cases]
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        list(pool.map(run, wanted))
    if failed:
        sys.exit("siege: failed " + " ".join(failed))
    print("siege: every case passed")


if __name__ == "__main__":
    main()
