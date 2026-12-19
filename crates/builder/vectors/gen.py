import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LARGE = os.environ.get("SW_LARGE_DIR", os.path.join(ROOT, "fixtures", "large"))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
FIRST = int(os.environ.get("SW_BUILDER_VECTOR_BLOCK", "71989964"))
BLOCKS = 3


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


def main():
    blocks = load_blocks(FIRST, FIRST + BLOCKS - 1)
    base_fee = int(blocks[FIRST]["block"]["baseFeePerGas"], 16)
    rows = []
    for number in range(FIRST, FIRST + BLOCKS):
        record = blocks[number]
        if int(record["block"]["baseFeePerGas"], 16) != base_fee:
            raise SystemExit("base fee changes inside the vector window")
        for raw, transaction, receipt in zip(record["raw_transactions"], record["block"]["transactions"],
                                             record["receipts"]):
            if strip(raw).startswith("7e"):
                continue
            rows.append({
                "raw": strip(raw), "sender": strip(receipt["from"]), "hash": strip(transaction["hash"]),
                "nonce": int(transaction["nonce"], 16), "gas": int(transaction["gas"], 16),
                "tip": int(receipt["effectiveGasPrice"], 16) - base_fee, "arrival": (len(rows) * 7) % 5,
            })
    order = plan_order(rows)
    out = ["pub type CandidateVector = (&'static [u8], &'static str, &'static str, u64, u64, u128, u64);",
           "pub const BASE_FEE: u64 = %d;" % base_fee, "pub const CANDIDATES: &[CandidateVector] = &["]
    for row in rows:
        out.append('    (b"%s", "%s", "%s", %d, %d, %d, %d),' % (
            row["raw"], row["sender"], row["hash"], row["nonce"], row["gas"], row["tip"], row["arrival"]))
    out.append("];")
    out.append("pub const TIP_ORDER: &[u32] = &[%s];" % ", ".join(str(index) for index in order))
    open(OUT, "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
