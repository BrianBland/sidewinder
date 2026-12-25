import argparse
import concurrent.futures
import json
import sys
import time
import urllib.error
import urllib.request


def get(api, path):
    request = urllib.request.Request(api.rstrip("/") + path, headers={"User-Agent": "sidewinder", "Accept": "application/json"})
    for wait in (1, 3, 9, None):
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as fault:
            if fault.code == 404:
                return None
            if wait is None or fault.code < 429:
                raise
        except (OSError, ValueError):
            if wait is None:
                raise
        time.sleep(wait)


def block_at(api, slot):
    header = get(api, f"/eth/v1/beacon/headers/{slot}")
    if header is None:
        return slot, None, None, None
    block = get(api, f"/eth/v2/beacon/blocks/{slot}")["data"]["message"]["body"]
    if "execution_payload" in block:
        execution = offered = block["execution_payload"]["block_hash"]
    else:
        bid = block["signed_execution_payload_bid"]["message"]
        execution, offered = bid["parent_block_hash"], bid["block_hash"]
    return slot, header["data"]["root"], execution, offered


def plain(parts):
    return tuple(None if part is None else part.removeprefix("0x") for part in parts)


def delays(name, late):
    late.sort()
    print(f"{name} after the start of its slot, ms: " + ", ".join(f"p{part} {late[len(late) * part // 100]}" for part in (10, 50, 90, 99)))


def revealed(args, said, late):
    slots = sorted({slot + ahead for slot in said for ahead in range(5)})
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        truth = {found[0]: plain(found[1:]) for found in pool.map(lambda slot: block_at(args.api, slot), slots)}
    wrong, kept, left = 0, 0, []
    for slot, pairs in sorted(said.items()):
        root, _, offered = truth[slot]
        if pairs != {(root, offered)}:
            wrong += 1
            print(f"payload {slot}: said {sorted(pairs)}, the API says {(root, offered)}")
        after = next((truth[later] for later in range(slot + 1, slot + 5) if truth[later][0]), None)
        if after and after[1] == offered:
            kept += 1
        elif after:
            left.append(slot)
    print(f"payload: {len(said) - wrong} of {len(said)} slots agree, {kept} were built on, {len(left)} were not {left[:12]}")
    delays("payload", late)
    return wrong


def heads(args):
    lines = [line.rstrip("\n").split("\t") for line in open(args.log)]
    said = {"H": {}, "F": {}, "R": {}}
    late = {"H": [], "R": []}
    for line in lines:
        if line[0] in said and len(line) >= 6:
            said[line[0]].setdefault(int(line[2]), set()).add((line[3], line[4]))
        if line[0] in late and int(line[6]) < 60_000:
            late[line[0]].append(int(line[6]))
    slots = sorted(set(said["H"]) | set(said["F"]))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        truth = {found[0]: plain(found[1:3]) for found in pool.map(lambda slot: block_at(args.api, slot), slots)}
    wrong = 0
    for kind, name in (("H", "head"), ("F", "final")):
        good = 0
        for slot, pairs in sorted(said[kind].items()):
            right = truth[slot]
            if pairs == {right}:
                good += 1
            else:
                wrong += 1
                print(f"{name} {slot}: said {sorted(pairs)}, the API says {right}")
        print(f"{name}: {good} of {len(said[kind])} slots agree")
    if said["H"]:
        first, last = min(said["H"]), max(said["H"])
        full = range(max(first, last - args.window), last + 1)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            real = [slot for slot, header in zip(full, pool.map(lambda slot: get(args.api, f"/eth/v1/beacon/headers/{slot}"), full)) if header]
        missed = [slot for slot in real if slot not in said["H"]]
        print(f"slots with a block from {full[0]} to {last}: {len(real)}, without a head here: {len(missed)} {missed[:12]}")
        delays("head", late["H"])
    if said["R"]:
        wrong += revealed(args, said["R"], late["R"])
    if args.now:
        point = get(args.api, "/eth/v1/beacon/states/head/finality_checkpoints")["data"]["finalized"]
        print(f"final here: slot {max(said['F'], default=None)}; the API now: epoch {point['epoch']} {point['root']}")
    return wrong


def pick(args):
    last = int(get(args.api, "/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"]) - args.back
    slot = last
    found = []
    from hashlib import sha256
    while len(found) < args.count:
        header = get(args.api, f"/eth/v1/beacon/headers/{slot}")
        if header:
            body = get(args.api, f"/eth/v2/beacon/blocks/{slot}")["data"]["message"]["body"]
            if "blob_kzg_commitments" in body:
                commitments = body["blob_kzg_commitments"]
            else:
                commitments = body["signed_execution_payload_bid"]["message"]["blob_kzg_commitments"]
            if commitments:
                hashes = ["01" + sha256(bytes.fromhex(text[2:])).hexdigest()[2:] for text in commitments]
                found.append(f"{slot} {header['data']['root'][2:]} {','.join(hashes)}")
        slot -= 1
    open(args.out, "w").write("\n".join(found) + "\n")
    print(f"{len(found)} blocks with {sum(line.count(',') + 1 for line in found)} blobs, slots {slot + 1} to {last}")
    return 0


def blobs(args):
    good = wrong = absent = 0
    for line in open(args.list):
        slot = line.split()[0]
        try:
            ours = open(f"{args.dir}/{slot}.bin", "rb").read()
        except FileNotFoundError:
            absent += 1
            continue
        theirs = b"".join(bytes.fromhex(blob[2:]) for blob in get(args.api, f"/eth/v1/beacon/blobs/{slot}")["data"])
        if ours == theirs and ours:
            good += 1
        else:
            wrong += 1
            print(f"{slot}: {len(ours)} bytes here, {len(theirs)} there")
    print(f"blobs: {good} blocks agree, {wrong} differ, {absent} were not fetched")
    return wrong + absent


def main():
    parser = argparse.ArgumentParser(description="Compares what beacon_driver printed with a beacon API.")
    parser.add_argument("--api", required=True)
    parts = parser.add_subparsers(dest="command", required=True)
    part = parts.add_parser("heads")
    part.add_argument("log")
    part.add_argument("--window", type=int, default=150)
    part.add_argument("--now", action="store_true")
    part.set_defaults(run=heads)
    part = parts.add_parser("pick")
    part.add_argument("out")
    part.add_argument("--count", type=int, default=300)
    part.add_argument("--back", type=int, default=64)
    part.set_defaults(run=pick)
    part = parts.add_parser("blobs")
    part.add_argument("list")
    part.add_argument("dir")
    part.set_defaults(run=blobs)
    args = parser.parse_args()
    sys.exit(1 if args.run(args) else 0)


main()
