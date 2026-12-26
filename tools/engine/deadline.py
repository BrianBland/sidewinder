import argparse
import bisect
import concurrent.futures
import http.client
import json
import multiprocessing
import os
import random
import secrets
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import drive


class Connection:
    def __init__(self, port, secret):
        self.port = port
        self.secret = secret
        self.link = http.client.HTTPConnection("127.0.0.1", port, timeout=600)
        self.next_id = 0
        self.wire_ms = 0.0

    def call(self, method, params):
        self.next_id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + drive.token(self.secret)}
        for attempt in range(2):
            try:
                began = time.perf_counter()
                self.link.request("POST", "/", body, headers)
                answer = self.link.getresponse().read()
                self.wire_ms = (time.perf_counter() - began) * 1000
                reply = json.loads(answer)
                break
            except (http.client.HTTPException, ConnectionError):
                self.link.close()
                self.link = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
                if attempt:
                    raise
        if isinstance(reply, list):
            failures = [item["error"] for item in reply if "error" in item]
            if failures:
                raise RuntimeError("%s: %d of %d failed, first %s" % (method, len(failures), len(reply), failures[0]))
            return [item["result"] for item in reply]
        if "error" in reply:
            raise RuntimeError("%s: %s" % (method, reply["error"]))
        return reply["result"]

    def batch(self, method, items):
        calls = []
        for params in items:
            self.next_id += 1
            calls.append({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        body = json.dumps(calls)
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + drive.token(self.secret)}
        self.link.request("POST", "/", body, headers)
        reply = json.loads(self.link.getresponse().read())
        failures = [item["error"] for item in reply if "error" in item]
        return len(failures), failures[0] if failures else None


def offsets(count, args, rng):
    if count == 0:
        return []
    if args.arrival == "chunks":
        groups = max(1, (count + args.chunk - 1) // args.chunk)
        return [args.window_ms * (index // args.chunk) / groups for index in range(count)]
    if args.arrival == "uniform":
        times = [rng.uniform(0, args.window_ms) for _ in range(count)]
    elif args.arrival == "bursty":
        bursts = sorted(rng.uniform(0, args.window_ms) for _ in range(args.bursts))
        times = [bursts[rng.randrange(len(bursts))] + rng.uniform(0, args.burst_ms) for _ in range(count)]
    else:
        times = [rng.uniform(args.deadline_ms - args.tail_ms, args.deadline_ms) for _ in range(count)]
    return sorted(times)


class Senders:
    def __init__(self, port, secret, count):
        context = multiprocessing.get_context("fork")
        self.link, remote = context.Pipe()
        self.process = context.Process(target=send_all, args=(remote, port, secret, count), daemon=True)
        self.process.start()
        remote.close()
        self.records = []

    def submit(self, items):
        slim = []
        for at, sequence, record in items:
            group = record if isinstance(record, list) else [record]
            first = len(self.records)
            self.records.extend(group)
            slim.append((at, sequence, [{"index": first + place, "raw": member["raw"]} for place, member in enumerate(group)]))
        self.link.send(slim)

    def finish(self):
        self.link.send(None)
        for index, sent, replied, status in self.link.recv():
            self.records[index].update(sent=sent, replied=replied, status=status)
        self.process.join()


def send_all(link, port, secret, count):
    pool = SenderPool(port, secret, count)
    while True:
        try:
            items = link.recv()
        except EOFError:
            return
        if items is None:
            break
        pool.submit(items)
    pool.close()
    link.send([(member["index"], member["sent"], member["replied"], member["status"]) for member in pool.records])


class SenderPool:
    def __init__(self, port, secret, count):
        self.lock = threading.Condition()
        self.queue = []
        self.records = []
        self.threads = []
        self.closed = False
        for _ in range(count):
            thread = threading.Thread(target=self.run, args=(Connection(port, secret),), daemon=True)
            thread.start()
            self.threads.append(thread)

    def submit(self, items):
        with self.lock:
            for item in items:
                bisect.insort(self.queue, item)
            self.lock.notify_all()

    def run(self, connection):
        while True:
            with self.lock:
                while not self.queue and not self.closed:
                    self.lock.wait()
                if self.closed and not self.queue:
                    return
                at, sequence, group = self.queue.pop(0)
            wait = at - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
            sent = time.perf_counter()
            for member in group:
                member["sent"] = sent
            try:
                if len(group) == 1:
                    connection.call("eth_sendRawTransaction", [group[0]["raw"]])
                    group[0]["status"] = "ok"
                else:
                    failed, first = connection.batch("eth_sendRawTransaction", [[member["raw"]] for member in group])
                    for member in group:
                        member["status"] = "ok" if failed == 0 else "batch:%d:%s" % (failed, str(first)[:120])
            except (RuntimeError, OSError, http.client.HTTPException) as error:
                for member in group:
                    member["status"] = str(error)[:160]
            replied = time.perf_counter()
            with self.lock:
                for member in group:
                    member["replied"] = replied
                    self.records.append(member)
                self.lock.notify_all()

    def close(self):
        with self.lock:
            self.closed = True
            self.lock.notify_all()
        for thread in self.threads:
            thread.join()


def percentile(values, fraction):
    if not values:
        return float("nan")
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def parse_log(path):
    reseals = {}
    gets = {}
    builds = {}
    for line in open(path, errors="replace"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3 or parts[0] != "E":
            continue
        if parts[1] == "reseal":
            fields = dict(zip(parts[4::2], parts[5::2]))
            reseals.setdefault(int(parts[2]), []).append(fields)
        elif parts[1] == "get":
            gets[int(parts[2])] = dict(zip(parts[4::2], parts[5::2]))
        elif parts[1] == "build":
            builds[int(parts[2])] = dict(zip(parts[4::2], parts[5::2]))
    return reseals, gets, builds


def start_engine(args, extra):
    secret = secrets.token_bytes(32)
    jwt_path = os.path.join(args.work, "engine.jwt")
    descriptor = os.open(jwt_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(descriptor, secret.hex().encode())
    os.close(descriptor)
    passthrough = [item for item in args.node if item != "--"]
    command = [sys.executable, "-I", os.path.join(ROOT, "tools", "node", "run.py"), "--work", args.work, "--rpc", args.rpc,
               "--anchor", str(args.anchor), "--count", "1", "--engine-listen", str(args.port), "--engine-jwt", jwt_path] + extra + passthrough
    log = open(args.log, "w")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    return secret, process


def replay(args):
    entries = [json.loads(line) for line in open(args.replay_payloads) if line.strip()]
    secret, process = start_engine(args, ["--engine-warm", "0"])
    rows = []
    try:
        if not drive.wait_ready(args.log, args.port, process, args.startup):
            sys.exit("engine did not come up; see %s" % args.log)
        control = Connection(args.port, secret)
        origin = dict(entries[0]["forkchoice"], headBlockHash=entries[0]["envelope"]["executionPayload"]["parentHash"])
        for position, entry in enumerate(entries * args.replay_rounds):
            if position and position % len(entries) == 0:
                back = control.call("engine_forkchoiceUpdatedV3", [origin, None])
                print("back\t%s" % back["payloadStatus"]["status"], flush=True)
            payload = entry["envelope"]["executionPayload"]
            began = time.perf_counter()
            status = control.call("engine_newPayloadV4", [payload, [], entry["parentBeaconBlockRoot"], entry["envelope"].get("executionRequests", [])])
            new_ms = (time.perf_counter() - began) * 1000
            began = time.perf_counter()
            landed = control.call("engine_forkchoiceUpdatedV3", [entry["forkchoice"], None])
            head_ms = (time.perf_counter() - began) * 1000
            row = {"number": entry["number"], "txs": len(payload["transactions"]), "gas": int(payload["gasUsed"], 16), "status": status["status"],
                   "head": landed["payloadStatus"]["status"], "new_ms": new_ms, "head_ms": head_ms}
            rows.append(row)
            print("%d\t%s\ttxs\t%d\tgas\t%d\tnew_ms\t%.3f\thead_ms\t%.3f\thead\t%s" % (row["number"], row["status"], row["txs"], row["gas"], new_ms, head_ms, row["head"]), flush=True)
            if status["status"] != "VALID" or landed["payloadStatus"]["status"] != "VALID":
                break
    finally:
        drive.stop(process, args.kill)
    measured = rows[args.skip:] if len(rows) > args.skip else rows
    valid = sum(1 for row in rows if row["status"] == "VALID")
    times = [row["new_ms"] for row in measured]
    print("replay\tvalid\t%d/%d\tnew_ms\tp50\t%.3f\tp99\t%.3f\tmax\t%.3f\tgas_mean\t%.0f" % (valid, len(entries) * args.replay_rounds, percentile(times, 0.5), percentile(times, 0.99), max(times or [0]), sum(row["gas"] for row in measured) / max(1, len(measured))))
    if valid != len(entries) * args.replay_rounds:
        sys.exit("replay: %d of %d payloads valid" % (valid, len(entries) * args.replay_rounds))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", default="https://base-rpc.publicnode.com")
    parser.add_argument("--anchor", type=int, required=True)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--port", type=int, default=18551)
    parser.add_argument("--work", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--out", default="")
    parser.add_argument("--startup", type=int, default=900)
    parser.add_argument("--slot-ms", type=float, default=200.0)
    parser.add_argument("--deadline-ms", type=float, default=150.0)
    parser.add_argument("--window-ms", type=float, default=200.0)
    parser.add_argument("--arrival", choices=["uniform", "bursty", "tail", "chunks"], default="uniform")
    parser.add_argument("--chunk", type=int, default=100)
    parser.add_argument("--pool-blocks", type=int, default=1)
    parser.add_argument("--gas-limit", type=int, default=0)
    parser.add_argument("--bursts", type=int, default=4)
    parser.add_argument("--burst-ms", type=float, default=2.0)
    parser.add_argument("--tail-ms", type=float, default=5.0)
    parser.add_argument("--senders", type=int, default=8)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--skip", type=int, default=20)
    parser.add_argument("--finalized-lag", type=int, default=8)
    parser.add_argument("--save-payloads", default="")
    parser.add_argument("--replay-payloads", default="")
    parser.add_argument("--replay-rounds", type=int, default=1)
    parser.add_argument("--kill", action="store_true")
    parser.add_argument("node", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    sys.setswitchinterval(0.0001)
    os.makedirs(args.work, exist_ok=True)
    if args.replay_payloads:
        replay(args)
        return
    directory = os.path.join(args.work, "engine-blocks")
    os.makedirs(directory, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        sources = list(pool.map(lambda number: drive.cached_block(args.rpc, directory, number), range(args.anchor + 1, args.anchor + 1 + args.count * args.pool_blocks)))
    blocks = sources[:args.count]
    feeds = [[raw for source in sources[position * args.pool_blocks:(position + 1) * args.pool_blocks] for raw in source["raw"] if not drive.is_deposit(raw)] for position in range(args.count)]
    secret, process = start_engine(args, [])
    rng = random.Random(args.seed)
    saved = open(args.save_payloads, "w") if args.save_payloads else None
    slots = []
    sent = []
    try:
        if not drive.wait_ready(args.log, args.port, process, args.startup):
            sys.exit("engine did not come up; see %s" % args.log)
        control = Connection(args.port, secret)
        senders = Senders(args.port, secret, args.senders)
        head = blocks[0]["parentHash"]
        heads = []
        included = {}
        sequence = 0
        start = time.perf_counter() + 0.5
        for position, block in enumerate(blocks):
            number = int(block["number"], 16)
            settled = heads[position - args.finalized_lag] if position >= args.finalized_lag else drive.UNKNOWN
            now = time.perf_counter()
            slip = max(0.0, now - start) * 1000
            start = max(start, now)
            if start > time.perf_counter():
                time.sleep(start - time.perf_counter())
            backlog = sum(1 for record in sent if record["raw"] not in included)
            began = time.perf_counter()
            attributes = drive.attributes(block, True)
            if args.gas_limit:
                attributes["gasLimit"] = hex(args.gas_limit)
            result = control.call("engine_forkchoiceUpdatedV3", [{"headBlockHash": head, "safeBlockHash": settled, "finalizedBlockHash": settled}, attributes])
            fcu_ms = (time.perf_counter() - began) * 1000
            if result["payloadStatus"]["status"] != "VALID" or not result.get("payloadId"):
                sys.exit("block %d: forkchoiceUpdated %r" % (number, result))
            user = feeds[position]
            items = []
            chunk = None
            for raw, offset in zip(user, offsets(len(user), args, rng)):
                record = {"raw": raw.lower(), "slot": position, "offset": offset, "start": start}
                sent.append(record)
                if args.arrival == "chunks":
                    if chunk is None or chunk[0]["offset"] != offset:
                        chunk = []
                        sequence += 1
                        items.append((start + offset / 1000.0, sequence, chunk))
                    chunk.append(record)
                else:
                    sequence += 1
                    items.append((start + offset / 1000.0, sequence, record))
            senders.submit(items)
            deadline = start + args.deadline_ms / 1000.0
            if deadline > time.perf_counter():
                time.sleep(deadline - time.perf_counter())
            asked = time.perf_counter()
            envelope = control.call("engine_getPayloadV4", [result["payloadId"]])
            answered = time.perf_counter()
            wire_ms = control.wire_ms
            payload = envelope["executionPayload"]
            for raw in payload["transactions"]:
                included.setdefault(raw.lower(), position)
            if saved is not None:
                saved.write(json.dumps({"number": number, "envelope": envelope, "parentBeaconBlockRoot": block["parentBeaconBlockRoot"],
                                        "forkchoice": {"headBlockHash": payload["blockHash"], "safeBlockHash": settled, "finalizedBlockHash": settled}}) + "\n")
                saved.flush()
            resumed = time.perf_counter()
            status = control.call("engine_newPayloadV4", [payload, [], block["parentBeaconBlockRoot"], []])
            landed_at = time.perf_counter()
            if status["status"] != "VALID":
                sys.exit("block %d: newPayload %r" % (number, status))
            head = payload["blockHash"]
            heads.append(head)
            landed = control.call("engine_forkchoiceUpdatedV3", [{"headBlockHash": head, "safeBlockHash": settled, "finalizedBlockHash": settled}, None])
            if landed["payloadStatus"]["status"] != "VALID":
                sys.exit("block %d: head update %r" % (number, landed))
            imported = time.perf_counter()
            new_ms = (landed_at - resumed) * 1000
            head_ms = (imported - landed_at) * 1000
            slot = {"number": number, "position": position, "same": head == block["hash"], "txs": len(payload["transactions"]), "user": len(user),
                    "fcu_ms": fcu_ms, "get_ms": (answered - asked) * 1000, "get_wire_ms": wire_ms, "overrun_ms": (answered - deadline) * 1000,
                    "late_ask_ms": (asked - deadline) * 1000, "import_ms": (imported - answered) * 1000, "new_ms": new_ms, "head_ms": head_ms, "slip_ms": slip, "backlog": backlog}
            slots.append(slot)
            print("%d\t%s\ttxs\t%d\tuser\t%d\tfcu_ms\t%.3f\tget_ms\t%.3f\toverrun_ms\t%.3f\timport_ms\t%.3f\tbacklog\t%d\tslip_ms\t%.1f" % (
                number, "same" if slot["same"] else "differ", slot["txs"], slot["user"], fcu_ms, slot["get_ms"], slot["overrun_ms"], slot["import_ms"], backlog, slip), flush=True)
            start = start + args.slot_ms / 1000.0
        senders.finish()
    finally:
        drive.stop(process, args.kill)
    reseals, gets, builds = parse_log(args.log)
    measured = [slot for slot in slots if slot["position"] >= args.skip]
    first = measured[0]["position"] if measured else len(slots)
    last = slots[-1]["position"] if slots else 0
    for slot in slots:
        lines = reseals.get(slot["number"], [])
        slot["reseals"] = len(lines)
        slot["reseal_ms"] = sum(float(line["total"]) for line in lines)
        slot["reseal_max_ms"] = max([float(line["total"]) for line in lines] or [0.0])
        slot["engine_get"] = gets.get(slot["number"], {})
        slot["engine_build"] = builds.get(slot["number"], {})
    for record in sent:
        record["included"] = included.get(record["raw"])
        record["delay"] = None if record["included"] is None else record["included"] - record["slot"]
        record["sent_offset"] = (record.get("sent", record["start"]) - record["start"]) * 1000
        record["to_deadline"] = args.deadline_ms - record["sent_offset"]
    if args.out:
        with open(args.out, "w") as out:
            for slot in slots:
                out.write(json.dumps(dict(slot, kind="slot")) + "\n")
            for record in sent:
                out.write(json.dumps({"kind": "tx", "slot": record["slot"], "offset": record["offset"], "sent_offset": record["sent_offset"], "status": record.get("status"), "included": record["included"], "delay": record["delay"]}) + "\n")
    gets_ms = [slot["get_ms"] for slot in measured]
    overruns = [slot["overrun_ms"] for slot in measured]
    print("deadline\tslots\t%d\tsame\t%d/%d\tarrival\t%s" % (len(measured), sum(slot["same"] for slot in measured), len(measured), args.arrival))
    print("deadline\tget_ms\tp50\t%.3f\tp99\t%.3f\tp999\t%.3f\tmax\t%.3f" % (percentile(gets_ms, 0.5), percentile(gets_ms, 0.99), percentile(gets_ms, 0.999), max(gets_ms or [0])))
    for name in ("get_wire_ms", "fcu_ms", "new_ms", "head_ms"):
        values = [slot[name] for slot in measured]
        print("deadline\t%s\tp50\t%.3f\tp90\t%.3f\tp99\t%.3f\tmax\t%.3f" % (name, percentile(values, 0.5), percentile(values, 0.9), percentile(values, 0.99), max(values or [0])))
    print("deadline\toverrun\tover_1ms\t%d\tover_5ms\t%d\tover_20ms\t%d\tp99_ms\t%.3f" % (sum(1 for value in overruns if value > 1), sum(1 for value in overruns if value > 5), sum(1 for value in overruns if value > 20), percentile(overruns, 0.99)))
    print("deadline\treseals\tper_block_p50\t%d\tper_block_max\t%d\tcost_p50_ms\t%.3f\tcost_p99_ms\t%.3f\tlongest_p99_ms\t%.3f" % (
        percentile([slot["reseals"] for slot in measured], 0.5), max([slot["reseals"] for slot in measured] or [0]),
        percentile([slot["reseal_ms"] for slot in measured], 0.5), percentile([slot["reseal_ms"] for slot in measured], 0.99), percentile([slot["reseal_max_ms"] for slot in measured], 0.99)))
    print("deadline\tbacklog\tp50\t%d\tmax\t%d\timport_p50_ms\t%.3f\tslip_max_ms\t%.1f" % (percentile([slot["backlog"] for slot in measured], 0.5), max([slot["backlog"] for slot in measured] or [0]), percentile([slot["import_ms"] for slot in measured], 0.5), max([slot["slip_ms"] for slot in measured] or [0])))
    window = [record for record in sent if first <= record["slot"] < last and record.get("status") == "ok"]
    buckets = [("after", None, 0.0), ("0-5", 0.0, 5.0), ("5-10", 5.0, 10.0), ("10-20", 10.0, 20.0), ("20-50", 20.0, 50.0), ("50+", 50.0, None)]
    for name, low, high in buckets:
        chosen = [record for record in window if (low is None or record["to_deadline"] >= low) and (high is None or record["to_deadline"] < high)]
        if not chosen:
            continue
        delays = {}
        for record in chosen:
            key = "never" if record["delay"] is None else str(min(record["delay"], 3))
            delays[key] = delays.get(key, 0) + 1
        print("deadline\tinclusion\tto_deadline_ms\t%s\ttxs\t%d\t%s" % (name, len(chosen), "\t".join("d%s\t%d" % (key, delays[key]) for key in sorted(delays))))
    early = [record for record in window if record["to_deadline"] >= 10.0]
    if early:
        print("deadline\tearly_included\t%.4f\tof\t%d" % (sum(1 for record in early if record["delay"] == 0) / len(early), len(early)))
    rejected = [record for record in sent if record.get("status") not in (None, "ok")]
    print("deadline\tsend_rejected\t%d\tsend_lag_p99_ms\t%.3f" % (len(rejected), percentile([record["sent_offset"] - record["offset"] for record in sent if "sent" in record], 0.99)))
    reasons = {}
    for record in rejected:
        reasons[record["status"]] = reasons.get(record["status"], 0) + 1
    for reason, count in sorted(reasons.items(), key=lambda item: -item[1])[:8]:
        print("deadline\trefused\t%d\t%s" % (count, reason))


if __name__ == "__main__":
    main()
