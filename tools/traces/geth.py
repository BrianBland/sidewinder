"""Compares our tracers with those of a go-ethereum binary over the state tests.

  python3 -I tools/traces/geth.py --driver DRIVER --geth GETH --work DIRECTORY --fixtures DIRECTORY...

For every fork one empty node of go-ethereum runs on this machine. Each case of the tests goes to its
debug_traceCall with the accounts of the test as state overrides and the block as block overrides.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

FORKS = ("Paris", "Shanghai", "Cancun", "Prague", "Osaka", "Amsterdam")
TIMES = {"Shanghai": "shanghaiTime", "Cancun": "cancunTime", "Prague": "pragueTime", "Osaka": "osakaTime", "Amsterdam": "amsterdamTime"}
BLOBS = {
    "Cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
    "Prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
    "Osaka": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
    "Amsterdam": {"target": 14, "max": 21, "baseFeeUpdateFraction": 11684671},
}
OPTIONS = [
    {"tracer": "muxTracer", "tracerConfig": {"callTracer": {"withLog": True}, "flatCallTracer": {}, "prestateTracer": {}, "4byteTracer": {}}},
    {"tracer": "flatCallTracer", "tracerConfig": {"convertParityErrors": True, "includePrecompiles": True}},
    {"tracer": "callTracer", "tracerConfig": {"onlyTopCall": True}},
    {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}},
    {"tracer": "prestateTracer", "tracerConfig": {"disableCode": True, "disableStorage": True}},
    {},
    {"enableMemory": True, "enableReturnData": True, "disableStorage": True, "limit": 300},
]
MOST_EXECUTION_GAS = 1 << 24
MOST_REQUEST = 4 << 20
OTHER_ERRORS = ("out of gas", "execution reverted", "max call depth exceeded", "insufficient balance for transfer", "write protection", "Out of gas", "Reverted")
PLACES = ("blockHash", "blockNumber", "transactionHash", "transactionPosition")


def free_ports(count):
    held = [socket.socket() for _ in range(count)]
    for one in held:
        one.bind(("127.0.0.1", 0))
    ports = [one.getsockname()[1] for one in held]
    for one in held:
        one.close()
    return ports


class Node:
    def __init__(self, geth, work, fork):
        port, other = free_ports(2)
        directory = os.path.join(work, fork)
        shutil.rmtree(directory, ignore_errors=True)
        os.makedirs(directory)
        config = {name: 0 for name in ("homesteadBlock", "eip150Block", "eip155Block", "eip158Block", "byzantiumBlock", "constantinopleBlock", "petersburgBlock", "istanbulBlock", "berlinBlock", "londonBlock", "terminalTotalDifficulty")}
        config["chainId"] = 1
        schedule = {}
        for name in FORKS[1 : FORKS.index(fork) + 1]:
            config[TIMES[name]] = 0
            if name in BLOBS:
                schedule[name.lower()] = BLOBS[name]
        if schedule:
            config["blobSchedule"] = schedule
        genesis = os.path.join(directory, "genesis.json")
        with open(genesis, "w") as file:
            json.dump({"config": config, "difficulty": "0x0", "gasLimit": "0x1c9c380", "alloc": {}}, file)
        data = ["--datadir", os.path.join(directory, "data")]
        subprocess.run([geth, "init"] + data + [genesis], check=True, capture_output=True)
        self.log = open(os.path.join(directory, "log"), "w")
        words = ["--http", "--http.addr", "127.0.0.1", "--http.port", str(port), "--http.api", "debug", "--nodiscover", "--maxpeers", "0", "--port", "0", "--ipcdisable", "--authrpc.port", str(other), "--rpc.gascap", "0", "--cache", "128"]
        self.process = subprocess.Popen([geth] + data + words, stdout=self.log, stderr=self.log)
        self.url = f"http://127.0.0.1:{port}"
        for _ in range(200):
            time.sleep(0.1)
            if self.process.poll() is not None:
                break
            if f"endpoint=127.0.0.1:{port} " not in open(self.log.name).read():
                continue
            try:
                if "result" in self.ask([{"jsonrpc": "2.0", "id": 0, "method": "debug_getRawHeader", "params": ["0x0"]}])[0]:
                    return
            except OSError:
                pass
        raise SystemExit(f"{fork}: the node of go-ethereum did not start")

    def ask(self, calls):
        request = urllib.request.Request(self.url, json.dumps(calls).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=120) as answer:
            return json.load(answer)

    def stop(self):
        self.process.terminate()
        self.process.wait()
        self.log.close()


def number(text):
    return int(text, 0)


def short(text):
    return hex(number(text))


def blob_fee(excess, fraction):
    total, term, step = 0, fraction, 1
    while term > 0:
        total += term
        term = term * excess // (fraction * step)
        step += 1
    return total // fraction


def request_of(test, fork, post):
    tx, env = test["transaction"], test["env"]
    at = post["indexes"]
    call = {"from": tx["sender"], "gas": short(tx["gasLimit"][at["gas"]]), "value": short(tx["value"][at["value"]]), "input": tx["data"][at["data"]], "nonce": short(tx["nonce"])}
    if tx.get("to"):
        call["to"] = tx["to"]
    for name in ("gasPrice", "maxFeePerGas", "maxPriorityFeePerGas", "maxFeePerBlobGas", "blobVersionedHashes"):
        if tx.get(name) is not None:
            call[name] = tx[name] if isinstance(tx[name], list) else short(tx[name])
    if "maxFeePerGas" in call:
        call.pop("gasPrice", None)
    lists = tx.get("accessLists")
    if lists and lists[at["data"]] is not None:
        call["accessList"] = lists[at["data"]]
    if tx.get("authorizationList") is not None:
        names = ("chainId", "nonce", "yParity", "r", "s")
        call["authorizationList"] = [{"address": entry["address"], **{name: short(entry.get(name, entry.get("v"))) for name in names}} for entry in tx["authorizationList"]]
    accounts = {}
    for address, account in test["pre"].items():
        accounts[address] = {"balance": short(account["balance"]), "nonce": short(account["nonce"]), "code": account["code"], "state": {"0x" + slot[2:].rjust(64, "0"): "0x" + value[2:].rjust(64, "0") for slot, value in account["storage"].items()}}
    block = {
        "number": short(env["currentNumber"]),
        "time": short(env["currentTimestamp"]),
        "gasLimit": short(env["currentGasLimit"]),
        "feeRecipient": env["currentCoinbase"],
        "prevRandao": "0x" + env.get("currentRandom", "0x0")[2:].rjust(64, "0"),
        "baseFeePerGas": short(env["currentBaseFee"]),
    }
    if fork in BLOBS:
        schedule = test.get("config", {}).get("blobSchedule", {}).get(fork)
        fraction = number(schedule["baseFeeUpdateFraction"]) if schedule else BLOBS[fork]["baseFeeUpdateFraction"]
        block["blobBaseFee"] = hex(blob_fee(number(env.get("currentExcessBlobGas", "0x0")), fraction))
    return call, {"stateOverrides": accounts, "blockOverrides": block}


def bare(value):
    if isinstance(value, dict):
        return {name: bare(held) for name, held in value.items() if name not in PLACES}
    return [bare(held) for held in value] if isinstance(value, list) else value


def first_difference(ours, theirs, path=""):
    if isinstance(ours, dict) and isinstance(theirs, dict):
        for name in sorted(set(ours) | set(theirs)):
            if name not in ours or name not in theirs:
                return f"{path}.{name} is only in {'ours' if name in ours else 'theirs'}: {str(ours.get(name, theirs.get(name)))[:120]}"
            found = first_difference(ours[name], theirs[name], f"{path}.{name}")
            if found:
                return found
        return None
    if isinstance(ours, list) and isinstance(theirs, list):
        for at, (left, right) in enumerate(zip(ours, theirs)):
            found = first_difference(left, right, f"{path}[{at}]")
            if found:
                return found
        return None if len(ours) == len(theirs) else f"{path} has {len(ours)} entries, not {len(theirs)}"
    return None if ours == theirs else f"{path} is {str(ours)[:160]}, not {str(theirs)[:160]}"


def beyond_calls(test, fork, post):
    """Whether debug_traceCall runs another case: an override switches a precompile off, storage given by one does not make a creation collide, and a call has no limit for execution gas."""
    if any(int(address, 16) <= 0x11 or int(address, 16) == 0x100 for address in test["pre"]):
        return True
    if any(held["storage"] and held["code"] == "0x" and number(held["nonce"]) == 0 for held in test["pre"].values()):
        return True
    return fork == "Amsterdam" and number(test["transaction"]["gasLimit"][post["indexes"]["gas"]]) > MOST_EXECUTION_GAS


def alike(ours, theirs):
    """Our traces name every failure of a precompile alike, go-ethereum has a text for each."""
    if isinstance(ours, dict) and isinstance(theirs, dict):
        if ours.get("error") in ("precompiled failed", "Built-in failed") and isinstance(theirs.get("error"), str) and theirs["error"] not in OTHER_ERRORS:
            theirs = {**theirs, "error": ours["error"]}
        return {name: alike(ours.get(name), held) for name, held in theirs.items()}
    if isinstance(ours, list) and isinstance(theirs, list) and len(ours) == len(theirs):
        return [alike(left, right) for left, right in zip(ours, theirs)]
    return theirs


def compare(job):
    driver, nodes, path, most, seed, forks = job
    found, notes = collections.Counter(), []
    with open(path) as file:
        tests = json.load(file)
    cases = [(name, fork, post) for name, test in tests.items() for fork, posts in test["post"].items() if fork in FORKS for post in posts]
    chosen = [at for at, (_, fork, post) in enumerate(cases) if fork in forks and not post.get("expectException")]
    kept = [at for at in chosen if not beyond_calls(tests[cases[at][0]], *cases[at][1:])]
    if len(kept) < len(chosen):
        found["cases left out, another case for a call"] += len(chosen) - len(kept)
    chosen = kept
    if len(chosen) > most:
        chosen = sorted(random.Random(seed).sample(chosen, most))
    if not chosen:
        return found, notes
    done = subprocess.run([driver, "--states", path, ",".join(map(str, chosen))] + [json.dumps(options) for options in OPTIONS], capture_output=True, env={"RUST_MIN_STACK": "67108864"})
    if done.returncode != 0:
        found["crashed"] += 1
        return found, [f"{path}: {done.stderr.decode('utf-8', 'replace')[-300:]}"]
    for line in done.stdout.splitlines():
        ours = json.loads(line)
        name, fork, post = cases[ours["at"]]
        if ours["name"] != name:
            found["unpaired"] += 1
            notes.append(f"{path}: case {ours['at']} is {ours['name']}, not {name}")
            continue
        if "refused" in ours:
            found["refused by us"] += 1
            notes.append(f"{name}: {ours['refused']}")
            continue
        call, overrides = request_of(tests[name], fork, post)
        calls = [{"jsonrpc": "2.0", "id": at, "method": "debug_traceCall", "params": [call, "0x0", {**options, **overrides}]} for at, options in enumerate(OPTIONS)]
        try:
            if len(json.dumps(calls)) > MOST_REQUEST:
                answers = [nodes[fork].ask([one])[0] for one in calls]
            else:
                answers = sorted(nodes[fork].ask(calls), key=lambda answer: answer["id"])
        except OSError as error:
            found["not answered"] += 1
            notes.append(f"{name}: {error}")
            continue
        if any(step["op"] == "BLOCKHASH" for step in ours["answers"][5]["structLogs"]):
            found["cases left out, the node has no such blocks"] += 1
            continue
        wrong, compared = False, False
        for at, answer in enumerate(answers):
            if "error" in answer:
                found[f"refused by go-ethereum {fork}: {answer['error']['message'][:80]}"] += 1
                continue
            compared = True
            difference = first_difference(bare(ours["answers"][at]), alike(bare(ours["answers"][at]), bare(answer["result"])))
            found[f"{'different' if difference else 'same'} {at}"] += 1
            if difference:
                wrong = True
                notes.append(f"{name} {fork} options {at}: {difference}")
        found["cases different" if wrong else "cases same" if compared else "cases refused"] += 1
    return found, notes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--geth", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--fixtures", required=True, nargs="+")
    parser.add_argument("--forks", default=",".join(FORKS))
    parser.add_argument("--filter", default="")
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("--cases", type=int, default=6)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=6)
    args = parser.parse_args()
    sys.setrecursionlimit(20000)
    threading.stack_size(256 << 20)
    files = []
    for top in args.fixtures:
        for directory, _, names in os.walk(top):
            files += [os.path.join(directory, name) for name in names if name.endswith(".json")]
    files = sorted(path for path in files if args.filter in path)
    random.Random(args.seed).shuffle(files)
    files = files[:: args.every]
    forks = args.forks.split(",")
    nodes = {}
    total = collections.Counter()
    try:
        for fork in forks:
            nodes[fork] = Node(args.geth, args.work, fork)
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for found, notes in pool.map(compare, [(args.driver, nodes, path, args.cases, args.seed + at, forks) for at, path in enumerate(files)]):
                total += found
                for note in notes:
                    print(note[:600], flush=True)
    finally:
        for node in nodes.values():
            node.stop()
    for name, count in sorted(total.items()):
        print(f"{count}\t{name}")
    bad = sum(count for name, count in total.items() if name.startswith(("cases different", "crashed", "unpaired", "not answered")))
    sys.exit(1 if bad or not total["cases same"] else 0)


if __name__ == "__main__":
    main()
