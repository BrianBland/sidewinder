import argparse
import collections
import json
import os
import random

TX_GAS_CAP = 1 << 24
COLD_ACCESS = 2600
COLD_SLOAD = 2100
SLOT_RESET = 2900
CALL_VALUE = 9000
CALL_OVERHEAD = 1000


def gather(prestate):
    contracts = collections.defaultdict(set)
    accounts = set()
    for name in sorted(os.listdir(prestate)):
        if not name[0].isdigit() or not name.endswith(".json"):
            continue
        record = json.load(open(os.path.join(prestate, name)))
        for address, slots in (record.get("storage") or {}).items():
            contracts[address].update(slots)
        accounts.update(record["accounts"])
    plain = sorted(accounts - set(contracts))
    return {address: sorted(slots) for address, slots in contracts.items()}, plain


def spread(contracts, plain, rng):
    count = TX_GAS_CAP // (COLD_ACCESS + CALL_OVERHEAD + COLD_SLOAD + SLOT_RESET)
    chosen = rng.sample(sorted(contracts), min(count, len(contracts)))
    return [], [(address, rng.choice(contracts[address])) for address in chosen]


def deep(contracts, plain, rng):
    count = TX_GAS_CAP // (COLD_SLOAD + SLOT_RESET)
    address = max(contracts, key=lambda key: len(contracts[key]))
    slots = contracts[address]
    return [], [(address, slot) for slot in rng.sample(slots, min(count, len(slots)))]


def accounts(contracts, plain, rng):
    count = TX_GAS_CAP // (COLD_ACCESS + CALL_VALUE)
    return rng.sample(plain, min(count, len(plain))), []


SHAPES = {"spread": spread, "deep": deep, "accounts": accounts}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prestate", default=os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "fixtures", "large", "prestate"))
    parser.add_argument("--shape", choices=sorted(SHAPES), required=True)
    parser.add_argument("--blocks", type=int, default=16)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    contracts, plain = gather(args.prestate)
    rng = random.Random(args.seed)
    with open(args.out, "w") as out:
        for block in range(args.blocks):
            touched, slots = SHAPES[args.shape](contracts, plain, rng)
            out.write("B %d\n" % block)
            for address in touched:
                out.write("A %s\n" % address)
            for address, slot in slots:
                out.write("S %s %s\n" % (address, slot.rjust(64, "0")))
    print("%s: %d blocks, %d accounts and %d slots per block" % (args.shape, args.blocks, len(touched), len(slots)))


if __name__ == "__main__":
    main()
