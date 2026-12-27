import signal
import time


def fields_of(line):
    out = {}
    for part in line.rstrip("\n").split("\t")[1:]:
        if "=" in part:
            name, value = part.split("=", 1)
            out[name] = value
    return out


def grouped(number):
    return "{:,}".format(int(number))


class Status:
    def __init__(self):
        self.head = None
        self.tip = 0
        self.peers = 0
        self.gossip_peers = 0
        self.previous = None
        self.rate = None
        self.following = False
        self.lag_ms = None
        self.safe = None
        self.finalized = None
        self.halted = None
        self.stopping = False
        self.last_error = None
        self.events = []

    def take(self, line):
        kind = line[:2]
        if kind == "P\t":
            fields = fields_of(line)
            try:
                now = (int(fields["t_ms"]), int(fields["verified"]), float(fields["mgas"]))
                self.head = int(fields["head"])
                self.peers = int(fields["peers"])
                self.tip = max(self.tip, int(fields["peer_latest"]), self.head)
            except (KeyError, ValueError):
                return
            if self.previous is not None and now[0] > self.previous[0]:
                seconds = (now[0] - self.previous[0]) / 1000
                self.rate = ((now[1] - self.previous[1]) / seconds, (now[2] - self.previous[2]) / seconds)
            self.previous = now
        elif kind == "C\t":
            try:
                self.gossip_peers = int(fields_of(line).get("cl_established", "0"))
            except ValueError:
                pass
        elif kind == "G\t":
            parts = line.rstrip("\n").split("\t")
            self.following = True
            try:
                self.head = max(self.head or 0, int(parts[1]))
                self.tip = max(self.tip, self.head)
                self.lag_ms = int(parts[parts.index("slot_to_commit_ms") + 1])
            except (ValueError, IndexError):
                pass
        elif kind == "S\t":
            parts = line.rstrip("\n").split("\t")
            try:
                self.safe = int(parts[1])
                self.finalized = int(parts[parts.index("finalized") + 1])
            except (ValueError, IndexError):
                pass
        elif kind == "E\t":
            parts = line.rstrip("\n").split("\t")
            if parts[-1] != "ok":
                self.last_error = " ".join(parts[1:])
                self.events.append("error: " + self.last_error)
        elif kind == "R\t":
            self.events.append("change of course: " + " ".join(line.split()[1:]))
        elif kind == "F\t":
            parts = line.rstrip("\n").split("\t")
            if parts[1:2] == ["halted"] and parts[2:3] != ["-"]:
                self.halted = " ".join(parts[2:])
            if parts[1:2] == ["head"] and len(parts) > 2 and parts[2].isdigit():
                self.head = int(parts[2])
        elif kind == "I\t":
            self.note(line.rstrip("\n").split("\t")[1:])

    def note(self, parts):
        name = parts[0] if parts else ""
        if name == "genesis" and parts[1:2] == ["initialized"]:
            self.events.append("wrote the genesis state, block 0 is %s" % parts[2])
        elif name == "coil" and len(parts) > 2 and parts[1] == "head":
            if parts[2] != "0":
                self.events.append("state on disk is at block %s" % grouped(parts[2]))
            self.head = int(parts[2]) if parts[2].isdigit() else self.head
        elif name == "backfill" and len(parts) > 5:
            self.events.append("%s peers answer; they are at block %s. Fetching and executing from block %s." % (parts[5], grouped(parts[3]), grouped(parts[1].split("..")[0])))
        elif name == "l1_start":
            self.events.append("reading L1 to learn which blocks are safe and finalized")
        elif name == "l1":
            self.events.append("L1: " + " ".join(parts[1:]))
        elif name == "light_client" and parts[1:2] == ["following"]:
            self.events.append("the light client follows Ethereum, and L1 is read from its own network")
        elif name == "jit" and parts[1:2] == ["unavailable"]:
            self.events.append("the JIT is off: this CPU or build lacks what its code needs")
        elif name == "stopping":
            self.stopping = True

    def line(self, resident_mb):
        clock = time.strftime("%H:%M:%S")
        if self.head is None:
            return "%s  starting, looking for peers (%d so far)" % (clock, self.peers)
        behind = max(0, self.tip - self.head)
        if self.following and behind < 600:
            where = "block %s  at the tip" % grouped(self.head)
            if self.lag_ms is not None:
                where += ", %d ms after its timestamp" % self.lag_ms
        elif self.tip == 0:
            where = "block %s  tip unknown yet" % grouped(self.head)
        else:
            where = "block %s  %s behind" % (grouped(self.head), grouped(behind))
        text = "%s  %s" % (clock, where)
        if self.rate is not None:
            text += "  %s blocks/s  %.0f Mgas/s" % (grouped(self.rate[0]), self.rate[1])
        text += "  peers %d+%d" % (self.peers, self.gossip_peers)
        if self.safe is not None:
            text += "  safe %s  finalized %s" % (grouped(self.safe), grouped(self.finalized or 0))
        if resident_mb:
            text += "  memory %.1f GB" % (resident_mb / 1024)
        return text


def memory_mb(pid):
    found = {"VmRSS:": 0, "VmSwap:": 0}
    try:
        with open("/proc/%d/status" % pid) as handle:
            for line in handle:
                name = line.split(None, 1)[0]
                if name in found:
                    found[name] = int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return found["VmRSS:"], found["VmSwap:"]


class EthereumStatus:
    def __init__(self):
        self.head = None
        self.fields = {}
        self.syncing = None
        self.halted = None
        self.stopping = False
        self.last_error = None
        self.events = []
        self.slot = None

    def take(self, line):
        kind, parts = line[:2], line.rstrip("\n").split("\t")
        if kind == "T\t":
            self.fields = fields_of(line)
            if self.fields.get("head", "").isdigit():
                self.head = int(self.fields["head"])
        elif kind == "Y\t":
            self.syncing = " ".join(part.replace("=", " ") for part in parts[1:])
        elif kind == "E\t" and parts[5:6] != ["ok"]:
            self.last_error = " ".join(parts[1:])
            self.events.append("error: " + self.last_error)
        elif kind == "F\t":
            head = fields_of(line).get("head", "")
            self.head = int(head) if head.isdigit() else self.head
        elif kind == "B\t":
            self.beacon(parts[1:])
        elif kind == "I\t":
            if parts[1] == "ready":
                self.events.append("state on disk is at block %s" % grouped(parts[2]))
                self.head, self.syncing = int(parts[2]), None
            elif parts[1] == "p2p" and parts[2:3] == ["listening"]:
                self.events.append("peers find this node at enode://%s@<its address>:%s" % (parts[3], parts[4]))
            elif parts[1] == "light_client":
                self.events.append("light client: " + " ".join(parts[2:]))
            elif parts[1] == "stopping":
                self.stopping = True

    def beacon(self, parts):
        if parts[0] == "H" and parts[1:2] and parts[1].isdigit():
            self.slot = int(parts[1])
        elif parts[:2] == ["I", "anchor"]:
            self.events.append("beacon chain: starts at %s" % " ".join(parts[2:3]).replace("=", " "))
        elif parts[:2] == ["I", "replayed"]:
            self.events.append("beacon chain: %s from the own disk" % " ".join(parts[2:4]).replace("=", " "))
        elif parts[:2] == ["W", "refused"]:
            self.events.append("beacon chain: refused the block %s: %s" % (parts[2], " ".join(parts[3:])))

    def line(self, resident_mb):
        clock, fields = time.strftime("%H:%M:%S"), self.fields
        if self.syncing:
            text = "%s  snap sync: %s" % (clock, self.syncing)
        elif self.head is None:
            return "%s  starting" % clock
        else:
            text = "%s  block %s" % (clock, grouped(self.head))
            age = int(time.time()) - int(fields.get("time") or 0)
            if fields.get("syncing") == "1":
                text += "  fetching the blocks up to the confirmed head"
            elif 0 <= age < 100:
                text += "  at the tip, %d s after its slot" % age
            elif fields.get("beacon_peers") == "0":
                text += "  looking for beacon peers"
            else:
                text += "  waiting for a confirmed head"
            text += "  peers %s+%s" % (fields.get("peers", "0"), fields.get("beacon_peers", "0"))
            if fields.get("finalized", "-").isdigit():
                text += "  finalized %s" % grouped(fields["finalized"])
        if self.slot is not None:
            text += "  slot %s" % grouped(self.slot)
        if resident_mb:
            text += "  memory %.1f GB" % (resident_mb / 1024)
        return text


class EngineStatus:
    def __init__(self):
        self.head = None
        self.waiting = 0
        self.imported = {"sealed": 0, "executed": 0}
        self.slowest_ms = 0.0
        self.halted = None
        self.stopping = False
        self.last_error = None
        self.events = []

    def take(self, line):
        kind, parts = line[:2], line.rstrip("\n").split("\t")
        name = parts[1] if len(parts) > 1 else ""
        if kind == "E\t" and name == "import" and len(parts) > 10:
            self.head = int(parts[2])
            self.imported[parts[4]] = self.imported.get(parts[4], 0) + 1
            self.slowest_ms = max(self.slowest_ms, float(parts[10]))
        elif kind == "E\t" and name in ("build", "warm") and "pool" in parts:
            self.waiting = int(parts[parts.index("pool") + 1])
        elif kind == "E\t" and name == "unwind":
            self.head = int(parts[2]) - 1
            self.events.append("change of course: block %s %s is taken back" % (grouped(parts[2]), parts[3]))
        elif kind == "E\t" and (name.endswith("_error") or name == "state_lost"):
            self.last_error = " ".join(parts[1:])
            self.events.append("error: " + self.last_error)
        elif kind == "I\t" and name == "engine" and parts[2:3] == ["listening"]:
            self.events.append("block %s. Waiting for the consensus client at http://%s" % (grouped(self.head or 0), parts[3]))
        elif kind == "I\t" and name == "rpc" and parts[2:3] == ["listening"]:
            self.events.append("JSON-RPC at http://%s" % parts[3])
        elif kind == "I\t" and name == "coil" and parts[2:3] == ["head"] and parts[3].isdigit():
            self.head = int(parts[3])
        elif kind == "I\t" and name == "stopping":
            self.stopping = True

    def line(self, resident_mb):
        own, others = self.imported["sealed"], sum(self.imported.values()) - self.imported["sealed"]
        text = "%s  block %s  %d built here, %d from elsewhere, the slowest checked in %.1f ms  %s transactions waiting" % (
            time.strftime("%H:%M:%S"), grouped(self.head or 0), own, others, self.slowest_ms, grouped(self.waiting))
        self.imported, self.slowest_ms = {"sealed": 0, "executed": 0}, 0.0
        if resident_mb:
            text += "  memory %.1f GB" % (resident_mb / 1024)
        return text


SWAP_WORTH_TELLING_MB = 256
SWAP_NOTE = "          The system has moved memory of the node to swap, and blocks wait for it to come back. docs/NODE.md, \"Swap\", says how to forbid that.\n"


class Readable:
    beats = ("P\t",)

    def __init__(self, every, status=None):
        self.status = status or Status()
        self.every = every
        self.shown = 0.0
        self.swap_told = False
        self.words = []
        self.hushed = False

    def aside(self, line):
        if line.startswith("I\t"):
            self.status.take(line)
        else:
            self.words.append(line)
            del self.words[:-12]

    def stopping(self, out):
        self.hushed = True
        out.write("stopping: finishing the block in hand and writing the state to disk. Again to kill.\n")
        out.flush()

    def show(self, line, pid, out):
        self.status.take(line)
        for event in self.status.events:
            out.write(time.strftime("%H:%M:%S") + "  " + event + "\n")
        del self.status.events[:]
        now = time.monotonic()
        if line.startswith(self.beats) and now - self.shown >= self.every and not self.hushed:
            self.shown = now
            resident, swapped = memory_mb(pid)
            out.write(self.status.line(resident) + (", %.1f GB more in swap" % (swapped / 1024) if swapped >= SWAP_WORTH_TELLING_MB else "") + "\n")
            if swapped >= SWAP_WORTH_TELLING_MB and not self.swap_told:
                self.swap_told = True
                out.write(SWAP_NOTE)
        out.flush()

    @property
    def halted(self):
        return self.status.halted

    def ended(self, code, interrupts, log, out):
        status = self.status
        head = grouped(status.head) if status.head is not None else "unknown"
        if status.halted is not None or (code == 1 and status.last_error):
            out.write("STOPPED by the node itself: %s.\n" % (status.halted or status.last_error))
            if status.halted is not None and "Nothing that was saved is lost" not in status.halted:
                meaning = "It refuses to go past a block it cannot reproduce. The state on disk is the last good block, %s." % head
            elif status.head is None:
                meaning = "It did not start, and nothing on disk was changed."
            else:
                meaning = "The next start goes on from the last saved block."
            out.write("%s Details: %s\n" % (meaning, log.path))
            return 1
        if code == 0 and interrupts:
            out.write("stopped cleanly at block %s. The same command resumes from there.\n" % head)
            return 0
        if code == 0:
            out.write("the node ended by itself at block %s (--until or --duration reached).\n" % head)
            return 0
        if interrupts > 1 or code == -signal.SIGKILL:
            out.write("killed before the state was written. Nothing is lost but time: the next start resumes from the last checkpoint on disk.\n")
            return 1
        reason = "signal %d" % -code if code < 0 else "exit code %d" % code
        out.write("STOPPED: the node process died (%s). Its last words:\n" % reason)
        for line in (self.words or log.tail)[-8:]:
            out.write("  " + line.rstrip("\n")[:300] + "\n")
        out.write("The next start resumes from the last checkpoint on disk. Full log: %s\n" % log.path)
        return 1


class ReadableEngine(Readable):
    beats = ("E\timport\t",)

    def __init__(self, every):
        super().__init__(every, EngineStatus())


class ReadableEthereum(Readable):
    beats = ("T\t", "Y\t")

    def __init__(self, every):
        super().__init__(every, EthereumStatus())
