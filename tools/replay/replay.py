import argparse
import hashlib
import json
import multiprocessing
import os
import re
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace
from ethereum import keccak

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
RPC = os.environ.get("SW_BASE_RPC", "")
WORK = os.environ.get("SW_REPLAY_DIR", "/tmp/sw-replay")
LARGE = os.path.join(ROOT, "fixtures", "large")
PRESTATE = os.environ.get("SW_PRESTATE_DIR", os.path.join(LARGE, "prestate"))
CODE_DIR = os.path.join(PRESTATE, "code")
CHAIN_ID = 8453
EMPTY_CODE_HASH = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
BATCH = 400
REPEAT = 3
SHOWN = 12
SCHED_FIELDS = ("transactions", "workers", "executions", "led", "refused")
def stage_blocks():
    status = rpc_batch([("eth_syncing", [])])[0]
    if status is False:
        return None
    stages = {stage["name"]: int(stage["block"], 16) for stage in status["stages"]}
    return stages["Execution"], min(stages["Finish"], stages["IndexAccountHistory"], stages["IndexStorageHistory"])


def rpc_batch(calls):
    if not RPC:
        sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
    results = []
    for start in range(0, len(calls), BATCH):
        chunk = calls[start:start + BATCH]
        body = json.dumps([{"jsonrpc": "2.0", "id": index, "method": method, "params": params}
                           for index, (method, params) in enumerate(chunk)]).encode()
        request = urllib.request.Request(RPC, data=body, headers={"content-type": "application/json"})
        with urllib.request.urlopen(request, timeout=300) as response:
            answers = json.loads(response.read())
        answers.sort(key=lambda answer: answer["id"])
        for answer, call in zip(answers, chunk):
            if "result" not in answer:
                raise RuntimeError("rpc %r failed: %r" % (call, answer.get("error")))
            results.append(answer["result"])
    return results


def build_driver():
    return workspace.build(WORK, {"replay_driver": os.path.join(HERE, "driver.rs")}, ("overflow-checks = true",))[0]


def block_files():
    names = sorted(name for name in os.listdir(LARGE) if name.endswith(".jsonl"))
    return [os.path.join(LARGE, name) for name in names]


def index_blocks():
    index = {}
    for path in block_files():
        with open(path, "rb") as handle:
            offset = 0
            for line in handle:
                match = re.match(rb'\{"number":\s*(\d+)', line)
                if match:
                    index[int(match.group(1))] = (path, offset)
                offset += len(line)
    return index


def load_block(index, number):
    path, offset = index[number]
    with open(path, "rb") as handle:
        handle.seek(offset)
        return json.loads(handle.readline())


def strip(text):
    return text[2:] if text.startswith("0x") else text


def store_code(code_hex):
    if code_hex == "":
        return ""
    name = hashlib.sha256(bytes.fromhex(code_hex)).hexdigest()
    path = os.path.join(CODE_DIR, name)
    if not os.path.exists(path):
        os.makedirs(CODE_DIR, exist_ok=True)
        temporary = "%s.%d" % (path, os.getpid())
        open(temporary, "w").write(code_hex)
        os.replace(temporary, path)
    return name


def load_code(name):
    if name == "":
        return ""
    return open(os.path.join(CODE_DIR, name)).read()


def empty_prestate(number):
    return {"number": number, "accounts": {}, "storage": {}, "blockhashes": {}}


def driver_input(record, prestate, codes):
    block = record["block"]
    beacon = block.get("parentBeaconBlockRoot")
    lines = ["block %d %d %d %s %s %s %s %s %d" % (
        int(block["number"], 16), int(block["timestamp"], 16), int(block["gasLimit"], 16),
        strip(block["baseFeePerGas"]), strip(block["miner"]), strip(block["mixHash"]), strip(block["parentHash"]),
        strip(beacon) if beacon else "-", CHAIN_ID)]
    for raw in record["raw_transactions"]:
        lines.append("tx " + strip(raw))
    for address, account in prestate["accounts"].items():
        if account is None:
            lines.append("absent " + address)
        else:
            code = codes[account["code"]] if account["code"] else "-"
            lines.append("account %s %s %d %s" % (address, account["balance"], account["nonce"], code))
    for address, slots in prestate["storage"].items():
        for slot, value in slots.items():
            lines.append("storage %s %s %s" % (address, slot, value))
    for number, block_hash in prestate["blockhashes"].items():
        lines.append("blockhash %s %s" % (number, block_hash))
    return "\n".join(lines) + "\n"


def parse_output(text):
    result = {"misses": [], "error": None, "receipts": [], "accounts": {}, "destroyed": [], "codes": {},
              "storage": {}, "natives": [], "native_txs": set(), "parallel": None}
    for line in text.splitlines():
        fields = line.split(" ")
        kind = fields[0]
        if kind == "miss":
            result["misses"].append(tuple(fields[1:]))
        elif kind == "native_tx":
            result["native_txs"].add(int(fields[1]))
        elif kind == "native":
            result["natives"].append(fields[1])
        elif kind == "error":
            result["error"] = " ".join(fields[1:])
        elif kind == "parallel_error":
            result["parallel_error"] = " ".join(fields[1:])
        elif kind == "parallel_match":
            result["parallel"] = {"match": fields[1] == "1"}
        elif kind == "time":
            result["parallel"].update(serial_ns=int(fields[1]), parallel_ns=int(fields[2]), repeat=int(fields[3]))
        elif kind == "sched":
            result["parallel"].update(zip(SCHED_FIELDS, (int(field) for field in fields[1:])))
        elif kind in ("gas_used", "blob_gas_used", "receipts_root", "logs_bloom"):
            result[kind] = fields[1]
        elif kind == "receipt":
            result["receipts"].append({"type": int(fields[2]), "status": int(fields[3]), "cumulative": int(fields[4]),
                                       "deposit_nonce": fields[5], "deposit_version": fields[6], "bloom": fields[7],
                                       "gas_used": int(fields[8]), "logs": []})
        elif kind == "log":
            topics = [topic for topic in fields[3][1:-1].split(",") if topic]
            result["receipts"][int(fields[1])]["logs"].append((fields[2], topics, fields[4] if len(fields) > 4 else ""))
        elif kind == "post":
            if fields[1] == "destroyed":
                result["destroyed"].append(fields[2])
            elif fields[1] == "account":
                result["accounts"][fields[2]] = {"balance": int(fields[3], 16), "nonce": int(fields[4]),
                                                 "code_hash": fields[5], "wiped": fields[6] == "1"}
            elif fields[1] == "code":
                result["codes"][fields[2]] = fields[3] if len(fields) > 3 else ""
            elif fields[1] == "storage":
                result["storage"].setdefault(fields[2], {})[fields[3]] = int(fields[4], 16)
    return result


def run_driver(driver, text, parallel=None):
    command = [driver]
    if parallel == "traced":
        command.append("--traced")
    elif parallel is not None:
        command += ["--parallel", str(parallel[0]), str(parallel[1])]
    done = subprocess.run(command, input=text.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode != 0:
        return {"misses": [], "error": "driver crashed: %s" % done.stderr.decode()[-400:], "receipts": []}
    return parse_output(done.stdout.decode())


def fetch_misses(misses, prestate, codes, number):
    tag = hex(number - 1)
    calls = []
    plans = []
    for miss in misses:
        if miss[0] == "account":
            address = "0x" + miss[1]
            plans.append(("account", miss[1], len(calls)))
            calls += [("eth_getBalance", [address, tag]), ("eth_getTransactionCount", [address, tag]),
                      ("eth_getCode", [address, tag])]
        elif miss[0] == "storage":
            plans.append(("storage", miss[1], miss[2], len(calls)))
            calls.append(("eth_getStorageAt", ["0x" + miss[1], "0x" + miss[2], tag]))
        else:
            plans.append(("blockhash", miss[1], len(calls)))
            calls.append(("eth_getBlockByNumber", [hex(int(miss[1])), False]))
    answers = rpc_batch(calls)
    for plan in plans:
        if plan[0] == "account":
            at = plan[2]
            balance, nonce, code = int(answers[at], 16), int(answers[at + 1], 16), strip(answers[at + 2])
            if balance == 0 and nonce == 0 and code == "":
                prestate["accounts"][plan[1]] = None
            else:
                name = store_code(code)
                codes[name] = code
                prestate["accounts"][plan[1]] = {"balance": "%x" % balance, "nonce": nonce, "code": name}
        elif plan[0] == "storage":
            prestate["storage"].setdefault(plan[1], {})[plan[2]] = strip(answers[plan[3]])
        else:
            answer = answers[plan[2]]
            prestate["blockhashes"][plan[1]] = strip(answer["hash"]) if answer else "00" * 32


def compare_block(record, result):
    problems = []
    block = record["block"]
    if result.get("error"):
        return ["execution error: " + result["error"]]
    if int(block["gasUsed"], 16) != int(result["gas_used"]):
        problems.append("gasUsed node=%d ours=%s" % (int(block["gasUsed"], 16), result["gas_used"]))
    node_blob = block.get("blobGasUsed")
    ours_blob = result["blob_gas_used"]
    if (str(int(node_blob, 16)) if node_blob is not None else "-") != ours_blob:
        problems.append("blobGasUsed node=%s ours=%s" % (node_blob, ours_blob))
    if strip(block["receiptsRoot"]) != result["receipts_root"]:
        problems.append("receiptsRoot")
    if strip(block["logsBloom"]) != result["logs_bloom"]:
        problems.append("logsBloom")
    receipts = record["receipts"]
    if len(receipts) != len(result["receipts"]):
        problems.append("receipt count node=%d ours=%d" % (len(receipts), len(result["receipts"])))
    for index, (node, ours) in enumerate(zip(receipts, result["receipts"])):
        where = "tx %d %s" % (index, node["transactionHash"])
        if int(node["status"], 16) != ours["status"]:
            problems.append("%s status node=%s ours=%d" % (where, node["status"], ours["status"]))
        if int(node["gasUsed"], 16) != ours["gas_used"]:
            problems.append("%s gasUsed node=%d ours=%d" % (where, int(node["gasUsed"], 16), ours["gas_used"]))
        if int(node["type"], 16) != ours["type"]:
            problems.append("%s type" % where)
        if strip(node["logsBloom"]) != ours["bloom"]:
            problems.append("%s bloom" % where)
        node_logs = [(strip(log["address"]), [strip(topic) for topic in log["topics"]], strip(log["data"]))
                     for log in node["logs"]]
        if node_logs != [(log[0], log[1], log[2]) for log in ours["logs"]]:
            problems.append("%s logs node=%d ours=%d" % (where, len(node_logs), len(ours["logs"])))
        node_nonce = str(int(node["depositNonce"], 16)) if node.get("depositNonce") is not None else "-"
        node_version = (str(int(node["depositReceiptVersion"], 16))
                        if node.get("depositReceiptVersion") is not None else "-")
        if node_nonce != ours["deposit_nonce"] or node_version != ours["deposit_version"]:
            problems.append("%s deposit nonce/version node=%s/%s ours=%s/%s" % (
                where, node_nonce, node_version, ours["deposit_nonce"], ours["deposit_version"]))
    return problems


def is_native(address):
    address = strip(address).lower()
    if address.startswith("b2" + "00" * 9):
        return True
    return address[:4] in ("b20f", "8453", "8130") and address[4:36] == "0" * 32


def transaction_tally(record, result):
    receipts = record["receipts"]
    ours = result.get("receipts") or []
    matched = 0
    unexplained = []
    for index, node in enumerate(receipts):
        same = False
        if index < len(ours):
            mine = ours[index]
            node_logs = [(strip(log["address"]), [strip(topic) for topic in log["topics"]], strip(log["data"]))
                         for log in node["logs"]]
            same = (int(node["status"], 16) == mine["status"] and int(node["gasUsed"], 16) == mine["gas_used"]
                    and node_logs == mine["logs"])
        if same:
            matched += 1
            continue
        evidence = node.get("to") is not None and is_native(node["to"])
        evidence = evidence or index in result.get("native_txs", ())
        for log in node["logs"]:
            evidence = evidence or is_native(log["address"])
        if not evidence:
            unexplained.append(index)
    return matched, len(receipts), unexplained


def expected_post_state(prestate, codes, result):
    accounts = {}
    storage = {}
    for address, account in prestate["accounts"].items():
        if account is None:
            accounts[address] = (0, 0, None)
        else:
            accounts[address] = (int(account["balance"], 16), account["nonce"], None)
    for address, slots in prestate["storage"].items():
        for slot, value in slots.items():
            storage[(address, slot)] = int(value, 16)
    for address in result["destroyed"]:
        accounts[address] = (0, 0, "")
        for key in list(storage):
            if key[0] == address:
                storage[key] = 0
    for address, account in result["accounts"].items():
        code = None
        if account["code_hash"] == EMPTY_CODE_HASH:
            code = ""
        elif address in result["codes"]:
            code = result["codes"][address]
        else:
            before = prestate["accounts"].get(address)
            code = codes[before["code"]] if before and before["code"] else ""
        accounts[address] = (account["balance"], account["nonce"], code)
        if account["wiped"]:
            for key in list(storage):
                if key[0] == address:
                    storage[key] = 0
    for address, slots in result["storage"].items():
        for slot, value in slots.items():
            storage[(address, slot)] = value
    return accounts, storage


def compare_post_state(number, prestate, codes, result):
    accounts, storage = expected_post_state(prestate, codes, result)
    tag = hex(number)
    calls = []
    node_accounts = {}
    node_storage = {}
    for address, (_, _, code) in accounts.items():
        node_accounts[address] = len(calls)
        calls += [("eth_getBalance", ["0x" + address, tag]), ("eth_getTransactionCount", ["0x" + address, tag])]
        if code is not None:
            calls.append(("eth_getCode", ["0x" + address, tag]))
    for address, slot in storage:
        node_storage[(address, slot)] = len(calls)
        calls.append(("eth_getStorageAt", ["0x" + address, "0x" + slot, tag]))
    answers = rpc_batch(calls)
    problems = []
    for address, (balance, nonce, code) in accounts.items():
        known = node_accounts[address]
        node_balance, node_nonce = int(answers[known], 16), int(answers[known + 1], 16)
        if code is not None and strip(answers[known + 2]) != code:
            problems.append("post code %s" % address)
        if node_balance != balance:
            problems.append("post balance %s node=%d ours=%d diff=%d" % (address, node_balance, balance,
                                                                       balance - node_balance))
        if node_nonce != nonce:
            problems.append("post nonce %s node=%d ours=%d" % (address, node_nonce, nonce))
    for key, value in storage.items():
        node_value = int(answers[node_storage[key]], 16)
        if node_value != value:
            problems.append("post storage %s %s node=%x ours=%x" % (key[0], key[1], node_value, value))
    return problems, len(accounts) + len(storage)


def prestate_path(number):
    return os.path.join(PRESTATE, "%d.json" % number)


def replay_block(job):
    driver, record_location, number, offline, parallel = job
    record = load_block({number: record_location}, number)
    path = prestate_path(number)
    codes = {}
    if os.path.exists(path):
        prestate = json.load(open(path))
        for account in prestate["accounts"].values():
            if account and account["code"] and account["code"] not in codes:
                codes[account["code"]] = load_code(account["code"])
    else:
        prestate = empty_prestate(number)
    rounds = 0
    fetched = False
    while True:
        rounds += 1
        result = run_driver(driver, driver_input(record, prestate, codes), parallel)
        if not result["misses"]:
            break
        if offline or parallel is not None:
            return number, ["offline prestate incomplete: %d misses" % len(result["misses"])], rounds, 0, (0, 0, []), None
        fetch_misses(result["misses"], prestate, codes, number)
        fetched = True
    if fetched:
        os.makedirs(PRESTATE, exist_ok=True)
        temporary = "%s.%d" % (path, os.getpid())
        json.dump(prestate, open(temporary, "w"), separators=(",", ":"))
        os.replace(temporary, path)
    problems = compare_block(record, result)
    problems += ["prestate unresolved " + item for item in prestate.get("unresolved", [])]
    measured = None
    if parallel is not None:
        measured = result.get("parallel")
        if measured is None or not measured.get("match"):
            problems.append("parallel execution differs from serial: %s" % result.get("parallel_error", "output"))
        else:
            measured["gas_used"] = int(result.get("gas_used", 0))
    keys = 0
    if not offline and not result.get("error"):
        state_problems, keys = compare_post_state(number, prestate, codes, result)
        problems += state_problems
    if problems and result.get("natives"):
        problems.insert(0, "touches native precompiles: " + " ".join(result["natives"]))
    return number, problems, rounds, keys, transaction_tally(record, result), measured


def quantile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))] if ordered else 0


def parallel_summary(workers, measurements):
    serial = [row["serial_ns"] for row in measurements]
    parallel = [row["parallel_ns"] for row in measurements]
    runs = sum(row["repeat"] for row in measurements)
    sums = dict((name, sum(row[name] for row in measurements)) for name in SCHED_FIELDS)
    lines = ["parallel summary: workers=%d blocks=%d best-of=%d" % (
        workers, len(measurements), measurements[0]["repeat"])]
    lines.append("  serial   per-block wall p50 %8.1f us  p99 %8.1f us  sum %10.1f ms" % (
        quantile(serial, 0.5) / 1e3, quantile(serial, 0.99) / 1e3, sum(serial) / 1e6))
    lines.append("  parallel per-block wall p50 %8.1f us  p99 %8.1f us  sum %10.1f ms" % (
        quantile(parallel, 0.5) / 1e3, quantile(parallel, 0.99) / 1e3, sum(parallel) / 1e6))
    ratios = [row["serial_ns"] / max(1, row["parallel_ns"]) for row in measurements]
    lines.append("  speedup  p50-of-ratios %.2fx  p50/p50 %.2fx  p99/p99 %.2fx  aggregate %.2fx" % (
        quantile(ratios, 0.5), quantile(serial, 0.5) / max(1, quantile(parallel, 0.5)),
        quantile(serial, 0.99) / max(1, quantile(parallel, 0.99)), sum(serial) / max(1, sum(parallel))))
    heavy = sorted(measurements, key=lambda row: -row["gas_used"])[:max(1, len(measurements) // 10)]
    lines.append("  heaviest decile by gas: serial p50 %.1f us, parallel p50 %.1f us, aggregate speedup %.2fx" % (
        quantile([row["serial_ns"] for row in heavy], 0.5) / 1e3,
        quantile([row["parallel_ns"] for row in heavy], 0.5) / 1e3,
        sum(row["serial_ns"] for row in heavy) / max(1, sum(row["parallel_ns"] for row in heavy))))
    scheduled = max(1, sums["transactions"])
    lines.append("  scheduled txs %d over %d runs: executions %.4f/tx, committed while workers ran %.4f/tx, "
                 "run again in order %.4f/tx" % (sums["transactions"], runs, sums["executions"] / scheduled,
                                                 sums["led"] / scheduled, sums["refused"] / scheduled))
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--from", dest="first", type=int, required=True)
    parser.add_argument("--to", dest="last", type=int, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--parallel", type=int)
    parser.add_argument("--traced", action="store_true")
    parser.add_argument("--driver")
    arguments = parser.parse_args()
    driver = os.path.abspath(arguments.driver) if arguments.driver else build_driver()
    index = index_blocks()
    stages = None
    if not arguments.offline:
        stages = stage_blocks()
        if stages is not None and stages[1] < stages[0]:
            raise SystemExit("node history is behind execution (%d < %d): the state at a block cannot be asked yet" % (stages[1], stages[0]))
    jobs = []
    for number in range(arguments.first, arguments.last + 1):
        if number not in index:
            print("%d missing block data" % number)
            continue
        jobs.append((driver, index[number], number, arguments.offline,
                     "traced" if arguments.traced else (arguments.parallel, REPEAT) if arguments.parallel else None))
    matched = 0
    failed = []
    native = []
    matched_transactions = 0
    total_transactions = 0
    unexplained = []
    measurements = []
    with multiprocessing.Pool(arguments.jobs) as pool:
        for number, problems, rounds, keys, tally, measured in pool.imap(replay_block, jobs, chunksize=1):
            if measured is not None and not problems:
                measurements.append(measured)
            matched_transactions += tally[0]
            total_transactions += tally[1]
            if tally[2] and problems and problems[0].startswith("touches native"):
                unexplained.append((number, tally[2]))
            if problems and problems[0].startswith("touches native"):
                native.append(number)
                print("%d NATIVE rounds=%d problems=%d" % (number, rounds, len(problems)))
                for problem in problems[:SHOWN]:
                    print("    " + problem)
            elif problems:
                failed.append(number)
                print("%d MISMATCH rounds=%d problems=%d" % (number, rounds, len(problems)))
                for problem in problems[:SHOWN]:
                    print("    " + problem)
            else:
                matched += 1
                print("%d ok rounds=%d state_keys=%d" % (number, rounds, keys))
            sys.stdout.flush()
    print("matched %d of %d blocks; %d mismatched blocks touch native precompiles; other mismatches: %s" % (
        matched, len(jobs), len(native), failed))
    print("transactions matched %d of %d; mismatched transactions without a native precompile touch: %s" % (
        matched_transactions, total_transactions, unexplained[:40]))
    if measurements and not arguments.traced:
        print("\n".join(parallel_summary(arguments.parallel, measurements)))
    if not arguments.offline and stage_blocks() != stages:
        print("node sync stages moved during the run; prestate fetched in this run is unreliable")
        sys.exit(2)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
