"""Hashes of settled Base blocks at fixed heights. Run: python3 -I crates/chainspec/vectors/milestones.py

Writes crates/chainspec/src/milestones/{base_mainnet,base_sepolia}.rs: one hash for each
multiple of MILESTONE_EVERY from the genesis block up to the finalized block.

  SW_BASE_RPC           JSON-RPC of a Base mainnet node that has every block; a node that
                        pruned its history does not do, https://mainnet.base.org does
  SW_BASE_SEPOLIA_RPC   the same for Base Sepolia
  SW_BASE_SEPOLIA_VOTES instead of it, a file with the output of
                          elnet_driver --sepolia --bootnode ENODE.. --vote-every 131072 --first 0 --last N
                        (tools/elnet): the hash that peers in at least three address ranges
                        name for each height, printed only when none of them disagrees.
                        On 22 December 2026 no public JSON-RPC of Base Sepolia had blocks
                        below 61,500,000, so the table came from here.

A network whose variable is empty is left as it is. Hashes that are in the file already are
checked against the answers and never replaced: a difference stops the script.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BATCH = 10
CHAINS = {
    "base_mainnet": (8453, os.environ.get("SW_BASE_RPC", "")),
    "base_sepolia": (84532, os.environ.get("SW_BASE_SEPOLIA_RPC", "")),
}
source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
out = os.path.join(source, "milestones")
EVERY = int(re.search(r"MILESTONE_EVERY: u64 = (\d+);", open(os.path.join(source, "milestones.rs")).read()).group(1))


def ask(rpc, calls):
    body = json.dumps([{"jsonrpc": "2.0", "id": at, "method": method, "params": params} for at, (method, params) in enumerate(calls)]).encode()
    for attempt in range(6):
        try:
            request = urllib.request.Request(rpc, body, {"content-type": "application/json", "user-agent": "json-rpc-client/1.0"})
            with urllib.request.urlopen(request, timeout=60) as response:
                answers = json.load(response)
            if isinstance(answers, list) and all(answer.get("result") is not None for answer in answers) and len(answers) == len(calls):
                return [answer["result"] for answer in sorted(answers, key=lambda answer: answer["id"])]
            problem = str(answers)[:200]
            if "pruned" in problem:
                break
        except (urllib.error.URLError, TimeoutError, ValueError) as error:
            problem = str(error)
        time.sleep(2 ** attempt)
    sys.exit("milestones: no answer: " + problem)


def votes(path):
    found = {}
    for line in open(path):
        if line.startswith("M\t"):
            _, number, value, ranges = line.split()
            if found.setdefault(int(number), value) != value or int(ranges) < 3:
                sys.exit("milestones: the votes for %s disagree" % number)
    if sorted(found) != list(range(0, len(found) * EVERY, EVERY)):
        sys.exit("milestones: %s has gaps" % path)
    return [found[number] for number in sorted(found)]


def settle(name, hashes, source):
    path = os.path.join(out, name + ".rs")
    old = known(path)
    if old != hashes[:len(old)]:
        sys.exit("milestones: %s differs from what %s says" % (path, source))
    write(path, hashes)
    print("%s: %d milestones, the last at %d" % (name, len(hashes), (len(hashes) - 1) * EVERY))


def known(path):
    return re.findall(r'"([0-9a-f]{64})"', open(path).read()) if os.path.exists(path) else []


def write(path, hashes):
    lines = ['    "%s",' % value for value in hashes]
    text = "pub const HASHES: [&str; %d] = [\n%s\n];\n" % (len(hashes), "\n".join(lines))
    with open(path + ".tmp", "w") as file:
        file.write(text)
    os.replace(path + ".tmp", path)


def main():
    os.makedirs(out, exist_ok=True)
    for name, (chain_id, rpc) in CHAINS.items():
        if not rpc:
            continue
        chain, finalized = ask(rpc, [("eth_chainId", []), ("eth_getBlockByNumber", ["finalized", False])])
        if int(chain, 16) != chain_id:
            sys.exit("milestones: %s answers for chain %s" % (rpc, chain))
        numbers = list(range(0, int(finalized["number"], 16) + 1, EVERY))
        hashes = []
        for start in range(0, len(numbers), BATCH):
            part = numbers[start:start + BATCH]
            for number, block in zip(part, ask(rpc, [("eth_getBlockByNumber", [hex(number), False]) for number in part])):
                if int(block["number"], 16) != number:
                    sys.exit("milestones: asked for %d, got %s" % (number, block["number"]))
                hashes.append(block["hash"][2:])
            if "localhost" not in rpc and "127.0.0.1" not in rpc:
                time.sleep(1)
        settle(name, hashes, rpc)
    if os.environ.get("SW_BASE_SEPOLIA_VOTES"):
        settle("base_sepolia", votes(os.environ["SW_BASE_SEPOLIA_VOTES"]), "the vote")


main()
