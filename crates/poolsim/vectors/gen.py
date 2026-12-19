import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LARGE = os.environ.get("SW_LARGE_DIR", os.path.join(ROOT, "fixtures", "large"))
PRESTATE = os.environ.get("SW_PRESTATE_DIR", os.path.join(LARGE, "prestate"))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
ANCHOR = int(os.environ.get("SW_POOLSIM_VECTOR_BLOCK", "71989964"))
BACK = 60
AHEAD = 400
MIN_TRANSACTION_GAS = 21000
SLOT_MS = 200
JITTER_SEED = 7
JITTER_MS = 200
SEAL_OFFSET_MS = 150
MASK = (1 << 64) - 1


def strip(text):
    return text[2:] if text.startswith("0x") else text


def load_blocks(first, last):
    found = {}
    names = sorted(name for name in os.listdir(LARGE) if name.endswith(".jsonl"))
    for name in names:
        with open(os.path.join(LARGE, name), "rb") as handle:
            for line in handle:
                match = re.match(rb'\{"number":\s*(\d+)', line)
                if match and first <= int(match.group(1)) <= last:
                    found[int(match.group(1))] = json.loads(line)
    return found


def load_prestate(number):
    path = os.path.join(PRESTATE, "%d.json" % number)
    if not os.path.exists(path):
        return None
    return json.load(open(path))


def load_code(name):
    return open(os.path.join(PRESTATE, "code", name)).read().strip()


def is_deposit(raw):
    return strip(raw).startswith("7e")


def fee_cap(transaction):
    return int(transaction.get("maxFeePerGas") or transaction["gasPrice"], 16)


def mix(value):
    state = (value + 0x9E3779B97F4A7C15) & MASK
    state = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    state = ((state ^ (state >> 27)) * 0x94D049BB133111EB) & MASK
    return state ^ (state >> 31)


def jitter(seed, transaction_hash, bound):
    word = int(strip(transaction_hash)[:16], 16)
    return mix(word ^ mix(seed)) % (bound + 1)


def simulate_gas_cap(users, deposit_gas, cap):
    used = deposit_gas
    dropped = set()
    included = []
    over_limit = 0
    chain_dropped = 0
    unreached = 0
    stopped = False
    included_after_rejection = False
    for index, (transaction, receipt) in enumerate(users):
        sender = receipt["from"]
        if sender in dropped:
            continue
        if stopped or cap - used < MIN_TRANSACTION_GAS:
            stopped = True
            unreached += 1
            continue
        if int(transaction["gas"], 16) > cap - used:
            over_limit += 1
            dropped.add(sender)
            chain_dropped += sum(1 for later, later_receipt in users[index + 1:] if later_receipt["from"] == sender)
            continue
        if over_limit:
            included_after_rejection = True
        included.append(index)
        used += int(receipt["gasUsed"], 16)
    return {"cap": cap, "included": included, "over_limit": over_limit, "chain_dropped": chain_dropped,
            "unreached": unreached, "gas_used": used, "mixed": included_after_rejection}


def choose_gas_cap(users, deposit_gas):
    best = None
    running = deposit_gas
    for transaction, receipt in users:
        for cap in (running + int(transaction["gas"], 16) - 1, running + MIN_TRANSACTION_GAS + 1):
            outcome = simulate_gas_cap(users, deposit_gas, cap)
            score = (outcome["chain_dropped"] > 0, outcome["mixed"], outcome["unreached"] > 0, len(outcome["included"]))
            if outcome["over_limit"] and (best is None or score > best[0]):
                best = (score, outcome)
        running += int(receipt["gasUsed"], 16)
    return best[1]


def first_touch(prestates, first, last, address):
    for number in range(first, last + 1):
        prestate = prestates.get(number)
        if prestate is not None and address in prestate["accounts"]:
            return number, prestate["accounts"][address]
    return None, None


def find_unfunded(blocks, prestates):
    for number in range(ANCHOR + 1, ANCHOR + AHEAD + 1):
        record = blocks.get(number)
        if record is None:
            continue
        for raw, transaction, receipt in zip(record["raw_transactions"], record["block"]["transactions"],
                                             record["receipts"]):
            if is_deposit(raw):
                continue
            sender = strip(receipt["from"])
            touched, account = first_touch(prestates, ANCHOR, number, sender)
            if touched is None or touched >= number:
                continue
            balance = int(account["balance"], 16) if account else 0
            nonce = account["nonce"] if account else 0
            if account and account["code"]:
                continue
            if nonce != int(transaction["nonce"], 16):
                continue
            if balance >= int(transaction["gas"], 16) * fee_cap(transaction) + int(transaction["value"], 16):
                continue
            return {"raw": strip(raw), "sender": sender, "exists": account is not None, "balance": balance,
                    "nonce": nonce, "touched": touched, "block": number}
    raise SystemExit("no unfunded sender found")


def find_stale(blocks, anchor_prestate):
    for number in range(ANCHOR - 1, ANCHOR - BACK - 1, -1):
        record = blocks.get(number)
        if record is None:
            continue
        for raw, transaction, receipt in zip(record["raw_transactions"], record["block"]["transactions"],
                                             record["receipts"]):
            if is_deposit(raw):
                continue
            sender = strip(receipt["from"])
            account = anchor_prestate["accounts"].get(sender)
            if account and account["nonce"] > int(transaction["nonce"], 16):
                return {"raw": strip(raw), "sender": sender, "hash": strip(transaction["hash"]), "block": number}
    raise SystemExit("no stale transaction found")


def merge_vectors(anchor_prestate, later_prestate):
    conflicts = []
    only_later = []
    for address, slots in later_prestate["storage"].items():
        for slot, value in slots.items():
            ours = anchor_prestate["storage"].get(address, {}).get(slot)
            if ours is None:
                if len(only_later) < 4:
                    only_later.append((address, slot, value))
            elif int(ours, 16) != int(value, 16) and len(conflicts) < 4:
                conflicts.append((address, slot, ours, value))
    accounts = []
    for address, account in later_prestate["accounts"].items():
        ours = anchor_prestate["accounts"].get(address)
        if ours and account and (ours["balance"], ours["nonce"]) != (account["balance"], account["nonce"]):
            if not ours["code"] and not account["code"] and len(accounts) < 4:
                accounts.append((address, ours["balance"], ours["nonce"], account["balance"], account["nonce"]))
    if not conflicts or not only_later or not accounts:
        raise SystemExit("adjacent prestates do not exercise the merge")
    return conflicts, only_later, accounts


def text(value):
    return '"%s"' % value


def main():
    blocks = load_blocks(ANCHOR - BACK, ANCHOR + AHEAD)
    prestates = {number: load_prestate(number) for number in range(ANCHOR, ANCHOR + AHEAD + 1)}
    record = blocks[ANCHOR]
    block = record["block"]
    parent = blocks[ANCHOR - 1]["block"]
    prestate = prestates[ANCHOR]
    rows = list(zip(record["raw_transactions"], block["transactions"], record["receipts"]))
    deposits = [row for row in rows if is_deposit(row[0])]
    users = [(row[1], row[2]) for row in rows if not is_deposit(row[0])]
    base_fee = int(block["baseFeePerGas"], 16)
    deposit_gas = sum(int(receipt["gasUsed"], 16) for _, _, receipt in deposits)
    priority = sum((int(receipt["effectiveGasPrice"], 16) - base_fee) * int(receipt["gasUsed"], 16)
                   for _, receipt in users)
    base = sum(base_fee * int(receipt["gasUsed"], 16) for _, receipt in users)
    l1 = sum(int(receipt["l1Fee"], 16) for _, receipt in users)
    senders = [receipt["from"] for _, receipt in users]
    pair = None
    for index, sender in enumerate(senders):
        later = [at for at in range(index + 1, len(senders)) if senders[at] == sender]
        if later:
            pair = (index, later[0])
            break
    if pair is None:
        raise SystemExit("anchor block has no sender with two transactions")
    gas_cap = choose_gas_cap(users, deposit_gas)
    stale = find_stale(blocks, prestate)
    unfunded = find_unfunded(blocks, prestates)
    conflicts, only_later, account_conflicts = merge_vectors(prestate, prestates[ANCHOR + 1])
    jitters = [jitter(JITTER_SEED, transaction["hash"], JITTER_MS) for transaction, _ in users]
    hidden = sum(1 for value in jitters if SLOT_MS - value > SEAL_OFFSET_MS)
    code_names = sorted(set(account["code"] for account in prestate["accounts"].values() if account and account["code"]))
    out = []
    out.append("pub type TransactionVector = (&'static [u8], &'static str, &'static str, u64);")
    out.append("pub type AccountVector = (&'static str, bool, &'static str, u64, usize);")
    out.append("pub type StorageVector = (&'static str, &'static str, &'static str);")
    out.append("pub type HeaderVector = (u64, &'static str, &'static str, u64, u64, u64, u64, u64, u64, &'static str);")
    out.append("pub type AccountConflictVector = (&'static str, &'static str, u64, &'static str, u64);")
    out.append("pub type StorageConflictVector = (&'static str, &'static str, &'static str, &'static str);")
    for name, header in (("PARENT", parent), ("ANCHOR", block)):
        out.append("pub const %s: HeaderVector = (%d, %s, %s, %d, %d, %d, %d, %d, %d, %s);" % (
            name, int(header["number"], 16), text(strip(header["hash"])), text(strip(header["parentHash"])),
            int(header["timestamp"], 16), int(header["timestampMs"], 16), int(header["gasLimit"], 16),
            int(header["gasUsed"], 16), int(header["baseFeePerGas"], 16), int(header["blobGasUsed"], 16),
            text(strip(header["extraData"]))))
    for name, key in (("ANCHOR_MINER", "miner"), ("ANCHOR_MIX_HASH", "mixHash"),
                      ("ANCHOR_BEACON_ROOT", "parentBeaconBlockRoot"), ("ANCHOR_STATE_ROOT", "stateRoot"),
                      ("ANCHOR_WITHDRAWALS_ROOT", "withdrawalsRoot"), ("ANCHOR_RECEIPTS_ROOT", "receiptsRoot"),
                      ("ANCHOR_TRANSACTIONS_ROOT", "transactionsRoot")):
        out.append("pub const %s: &str = %s;" % (name, text(strip(block[key]))))
    out.append("pub const SEQUENCER_COUNT: usize = %d;" % len(deposits))
    out.append("pub const SEQUENCER_GAS_USED: u64 = %d;" % deposit_gas)
    out.append("pub const ACTUAL_PRIORITY_FEES: u128 = %d;" % priority)
    out.append("pub const ACTUAL_BASE_FEES: u128 = %d;" % base)
    out.append("pub const ACTUAL_L1_FEES: u128 = %d;" % l1)
    out.append("pub const TRANSACTIONS: &[TransactionVector] = &[")
    for raw, transaction, receipt in rows:
        out.append("    (b%s, %s, %s, %d)," % (text(strip(raw)), text(strip(receipt["from"])),
                                             text(strip(transaction["hash"])), int(receipt["gasUsed"], 16)))
    out.append("];")
    out.append("pub const CODES: &[&[u8]] = &[")
    for name in code_names:
        out.append("    b%s," % text(load_code(name)))
    out.append("];")
    out.append("pub const ACCOUNTS: &[AccountVector] = &[")
    for address, account in prestate["accounts"].items():
        if account is None:
            out.append("    (%s, false, %s, 0, 0)," % (text(address), text("0")))
        else:
            code = code_names.index(account["code"]) + 1 if account["code"] else 0
            out.append("    (%s, true, %s, %d, %d)," % (text(address), text(account["balance"]), account["nonce"], code))
    out.append("];")
    out.append("pub const STORAGE: &[StorageVector] = &[")
    for address, slots in prestate["storage"].items():
        for slot, value in slots.items():
            out.append("    (%s, %s, %s)," % (text(address), text(slot), text(value)))
    out.append("];")
    out.append("pub const BLOCK_HASHES: &[(u64, &str)] = &[")
    for number, block_hash in prestate["blockhashes"].items():
        out.append("    (%s, %s)," % (number, text(block_hash)))
    out.append("];")
    out.append("pub const SAME_SENDER_PAIR: (usize, usize) = (%d, %d);" % pair)
    out.append("pub const GAS_CAP: u64 = %d;" % gas_cap["cap"])
    out.append("pub const GAS_CAP_INCLUDED: &[usize] = &[%s];" % ", ".join(str(index) for index in gas_cap["included"]))
    out.append("pub const GAS_CAP_OVER_LIMIT: u32 = %d;" % gas_cap["over_limit"])
    out.append("pub const GAS_CAP_CHAIN_DROPPED: u32 = %d;" % gas_cap["chain_dropped"])
    out.append("pub const GAS_CAP_UNREACHED: u32 = %d;" % gas_cap["unreached"])
    out.append("pub const GAS_CAP_GAS_USED: u64 = %d;" % gas_cap["gas_used"])
    out.append("pub const STALE: (&str, &str, &str) = (%s, %s, %s);" % (
        text(stale["raw"]), text(stale["sender"]), text(stale["hash"])))
    out.append("pub const UNFUNDED_FIRST_TOUCH_BLOCK: u64 = %d;" % unfunded["touched"])
    out.append("pub const UNFUNDED: (&str, &str, bool, &str, u64) = (%s, %s, %s, %s, %d);" % (
        text(unfunded["raw"]), text(unfunded["sender"]), "true" if unfunded["exists"] else "false",
        text("%x" % unfunded["balance"]), unfunded["nonce"]))
    out.append("pub const MERGE_LATER_BLOCK: u64 = %d;" % (ANCHOR + 1))
    out.append("pub const MERGE_STORAGE_CONFLICTS: &[StorageConflictVector] = &[")
    for item in conflicts:
        out.append("    (%s, %s, %s, %s)," % tuple(text(part) for part in item))
    out.append("];")
    out.append("pub const MERGE_STORAGE_ONLY_LATER: &[StorageVector] = &[")
    for item in only_later:
        out.append("    (%s, %s, %s)," % tuple(text(part) for part in item))
    out.append("];")
    out.append("pub const MERGE_ACCOUNT_CONFLICTS: &[AccountConflictVector] = &[")
    for address, balance, nonce, later_balance, later_nonce in account_conflicts:
        out.append("    (%s, %s, %d, %s, %d)," % (text(address), text(balance), nonce, text(later_balance), later_nonce))
    out.append("];")
    out.append("pub const JITTER_SEED: u64 = %d;" % JITTER_SEED)
    out.append("pub const JITTER_MS: u64 = %d;" % JITTER_MS)
    out.append("pub const SEAL_OFFSET_MS: u64 = %d;" % SEAL_OFFSET_MS)
    out.append("pub const JITTERS: &[u64] = &[%s];" % ", ".join(str(value) for value in jitters))
    out.append("pub const HIDDEN_FROM_PREVIOUS_SLOT: u32 = %d;" % hidden)
    open(OUT, "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
