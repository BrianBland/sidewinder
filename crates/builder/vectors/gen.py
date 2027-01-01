import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LARGE = os.environ.get("SW_LARGE_DIR", os.path.join(ROOT, "fixtures", "large"))
PRESTATE = os.environ.get("SW_PRESTATE_DIR", os.path.join(LARGE, "prestate"))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
FIRST = int(os.environ.get("SW_BUILDER_VECTOR_BLOCK", "71989964"))
BLOCKS = 3
MIN_TRANSACTION_GAS = 21000
HEADER = [
    ("parentHash", 32), ("sha3Uncles", 32), ("miner", 20), ("stateRoot", 32), ("transactionsRoot", 32),
    ("receiptsRoot", 32), ("logsBloom", 256), ("difficulty", None), ("number", None), ("gasLimit", None),
    ("gasUsed", None), ("timestamp", None), ("extraData", 0), ("mixHash", 32), ("nonce", 8),
    ("baseFeePerGas", None), ("withdrawalsRoot", 32), ("blobGasUsed", None), ("excessBlobGas", None),
    ("parentBeaconBlockRoot", 32), ("requestsHash", 32),
]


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


def rlp(payload, base=0x80):
    if base == 0x80 and len(payload) == 1 and payload[0] < 0x80:
        return payload
    if len(payload) < 56:
        return bytes([base + len(payload)]) + payload
    size = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + payload


def encoded_header(block):
    fields = []
    for name, width in HEADER:
        if width is None:
            value = int(block[name], 16)
            fields.append(value.to_bytes((value.bit_length() + 7) // 8, "big"))
        else:
            fields.append(bytes.fromhex(strip(block[name])))
            if width and len(fields[-1]) != width:
                raise SystemExit("%s is %d bytes long" % (name, len(fields[-1])))
    return rlp(b"".join(rlp(field) for field in fields), 0xC0).hex()


def plan_order(rows):
    chains = {}
    for index, row in enumerate(rows):
        chains.setdefault(row["sender"], []).append(index)
    for members in chains.values():
        members.sort(key=lambda index: (rows[index]["nonce"], index))
    cursor = {sender: 0 for sender in chains}
    order = []
    while True:
        heads = []
        for sender, members in chains.items():
            at = cursor[sender]
            if at is None or at >= len(members):
                continue
            if at > 0 and rows[members[at]]["nonce"] != rows[members[at - 1]]["nonce"] + 1:
                cursor[sender] = None
                continue
            heads.append(members[at])
        if not heads:
            return order
        best = min(heads, key=lambda index: (-rows[index]["tip"], rows[index]["arrival"], index))
        order.append(best)
        cursor[rows[best]["sender"]] += 1


def within_gas(users, used, limit):
    included, passed = [], set()
    for index, user in enumerate(users):
        if limit - used < MIN_TRANSACTION_GAS:
            break
        if user["sender"] in passed:
            continue
        if user["gas"] > limit - used:
            passed.add(user["sender"])
            continue
        included.append(index)
        used += user["used"]
    return included, used


def choose_gas_limit(users, used):
    best = None
    running = used
    for user in users:
        for limit in (running + user["gas"] - 1, running + MIN_TRANSACTION_GAS + 1):
            included, total = within_gas(users, used, limit)
            skipped = [index for index in range(len(users)) if index not in included]
            jumped = bool(included) and bool(skipped) and skipped[0] < included[-1]
            if best is None or (jumped, len(included)) > best[0]:
                best = ((jumped, len(included)), limit, included, total)
        running += user["used"]
    return best[1:]


def main():
    blocks = load_blocks(FIRST - 1, FIRST + BLOCKS - 1)
    anchor = blocks[FIRST]["block"]
    prestate = json.load(open(os.path.join(PRESTATE, "%d.json" % FIRST)))
    base_fee = int(anchor["baseFeePerGas"], 16)
    rows, deposits, deposit_gas = [], [], []
    users = 0
    for number in range(FIRST, FIRST + BLOCKS):
        record = blocks[number]
        if int(record["block"]["baseFeePerGas"], 16) != base_fee:
            raise SystemExit("base fee changes inside the vector window")
        for raw, transaction, receipt in zip(record["raw_transactions"], record["block"]["transactions"],
                                             record["receipts"]):
            used = int(receipt["gasUsed"], 16)
            if strip(raw).startswith("7e"):
                if number == FIRST:
                    deposits.append(strip(raw))
                    deposit_gas.append(used)
                continue
            users += number == FIRST
            rows.append({
                "raw": strip(raw), "sender": strip(receipt["from"]), "hash": strip(transaction["hash"]),
                "nonce": int(transaction["nonce"], 16), "gas": int(transaction["gas"], 16), "used": used,
                "tip": int(receipt["effectiveGasPrice"], 16) - base_fee, "arrival": (len(rows) * 7) % 5,
            })
    order = plan_order(rows)
    own = rows[:users]
    pair = next(at for at in range(1, users - 2) if own[at]["sender"] == own[at + 1]["sender"])
    limit, within, within_used = choose_gas_limit(own, sum(deposit_gas))
    names = sorted(set(account["code"] for account in prestate["accounts"].values() if account and account["code"]))
    if prestate["blockhashes"]:
        raise SystemExit("the anchor block reads block hashes")
    out = ["pub type CandidateVector = (&'static [u8], &'static str, &'static str, u64, u64, u128, u64);",
           "pub const BASE_FEE: u64 = %d;" % base_fee, "pub const CANDIDATES: &[CandidateVector] = &["]
    for row in rows:
        out.append('    (b"%s", "%s", "%s", %d, %d, %d, %d),' % (
            row["raw"], row["sender"], row["hash"], row["nonce"], row["gas"], row["tip"], row["arrival"]))
    out.append("];")
    out.append("pub const TIP_ORDER: &[u32] = &[%s];" % ", ".join(str(index) for index in order))
    out.append('pub const PARENT: &[u8] = b"%s";' % encoded_header(blocks[FIRST - 1]["block"]))
    out.append('pub const ANCHOR: &[u8] = b"%s";' % encoded_header(anchor))
    out.append('pub const ANCHOR_HASH: &str = "%s";' % strip(anchor["hash"]))
    out.append("pub const DEPOSITS: &[&[u8]] = &[%s];" % ", ".join('b"%s"' % raw for raw in deposits))
    out.append("pub const USERS: usize = %d;" % users)
    out.append("pub const GAS_USED: &[u64] = &[%s];" % ", ".join(str(used) for used in deposit_gas + [user["used"] for user in own]))
    out.append("pub const PRIORITY_FEES: u128 = %d;" % sum(user["tip"] * user["used"] for user in own))
    out.append("pub const PAIR: usize = %d;" % pair)
    out.append("pub const SMALL_GAS_LIMIT: u64 = %d;" % limit)
    out.append("pub const WITHIN_SMALL_GAS_LIMIT: &[usize] = &[%s];" % ", ".join(str(index) for index in within))
    out.append("pub const SMALL_GAS_USED: u64 = %d;" % within_used)
    out.append("pub const CODES: &[&[u8]] = &[")
    for name in names:
        out.append('    b"%s",' % open(os.path.join(PRESTATE, "code", name)).read().strip())
    out.append("];")
    out.append("pub const ACCOUNTS: &[(&str, &str, u64, usize)] = &[")
    for address, account in prestate["accounts"].items():
        if account is not None:
            code = names.index(account["code"]) + 1 if account["code"] else 0
            out.append('    ("%s", "%s", %d, %d),' % (address, account["balance"].rjust(64, "0"), account["nonce"], code))
    out.append("];")
    out.append("pub const STORAGE: &[(&str, &str, &str)] = &[")
    for address, slots in prestate["storage"].items():
        for slot, value in slots.items():
            out.append('    ("%s", "%s", "%s"),' % (address, slot.rjust(64, "0"), value.rjust(64, "0")))
    out.append("];")
    open(OUT, "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
