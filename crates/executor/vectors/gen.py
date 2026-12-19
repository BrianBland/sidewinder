import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "replay"))

import replay

OUT = os.path.join(HERE, "..", "src", "vectors.rs")
BLOCKS = [int(item) for item in os.environ.get("SW_EXECUTOR_VECTOR_BLOCKS", "71989827,71990322").split(",")]


def quoted(items):
    return "&[" + ", ".join('"%s"' % item for item in items) + "]"


def quoted_bytes(items):
    return "&[" + ", ".join('b"%s"' % item for item in items) + "]"


def trimmed(value):
    return "%x" % value


def node_post_state(number, prestate, codes, source):
    tag = hex(number)
    calls = []
    plans = []
    for address, account in prestate["accounts"].items():
        known = source.account(address, number + 1) if source else None
        if known is None:
            plans.append((address, None, len(calls)))
            calls += [("eth_getBalance", ["0x" + address, tag]), ("eth_getTransactionCount", ["0x" + address, tag]),
                      ("eth_getCode", ["0x" + address, tag])]
        else:
            plans.append((address, known, None))
    slots = []
    for address, entries in prestate["storage"].items():
        for slot in entries:
            known = source.storage(address, slot, number + 1) if source else None
            if known is None:
                slots.append((address, slot, None, len(calls)))
                calls.append(("eth_getStorageAt", ["0x" + address, "0x" + slot, tag]))
            else:
                slots.append((address, slot, known, None))
    answers = replay.rpc_batch(calls)
    accounts = []
    for address, known, at in plans:
        before = prestate["accounts"][address]
        before_state = (0, 0, replay.EMPTY_CODE_HASH)
        if before is not None:
            before_code = codes[before["code"]] if before["code"] else ""
            before_state = (int(before["balance"], 16), before["nonce"], replay.code_keccak(before_code))
        if known is None:
            after = (int(answers[at], 16), int(answers[at + 1], 16),
                     replay.code_keccak(replay.strip(answers[at + 2])))
        else:
            after = (known[0], known[1], known[2] or replay.EMPTY_CODE_HASH)
        if after != before_state:
            accounts.append((address, after))
    storage = []
    for address, slot, known, at in slots:
        after = known if known is not None else int(answers[at], 16)
        if after != int(prestate["storage"][address][slot], 16):
            storage.append((address, slot, after))
    return accounts, storage


def main():
    stages = replay.stage_blocks()
    source = None
    if stages is not None and stages[1] < stages[0]:
        source = replay.Overlay(replay.OVERLAY)
        assert source.tip == stages[0]
    index = replay.index_blocks()
    code_names = []
    blocks = []
    for number in BLOCKS:
        record = replay.load_block(index, number)
        prestate = json.load(open(replay.prestate_path(number)))
        assert not prestate.get("unresolved")
        codes = {}
        for account in prestate["accounts"].values():
            if account and account["code"]:
                codes[account["code"]] = replay.load_code(account["code"])
                if account["code"] not in code_names:
                    code_names.append(account["code"])
        blocks.append((number, record, prestate, node_post_state(number, prestate, codes, source)))
    lines = [
        "pub type AccountVector = (&'static str, &'static str, u64, usize);",
        "pub type StorageVector = (&'static str, &'static str, &'static str);",
        "pub type ReceiptVector = (u8, bool, u64, i64, i64);",
        "pub type PostAccountVector = (&'static str, &'static str, u64, &'static str);",
        "pub struct BlockVector {",
        "    pub number: u64,",
        "    pub timestamp: u64,",
        "    pub gas_limit: u64,",
        "    pub base_fee: &'static str,",
        "    pub coinbase: &'static str,",
        "    pub prevrandao: &'static str,",
        "    pub parent_hash: &'static str,",
        "    pub parent_beacon_block_root: &'static str,",
        "    pub transactions: &'static [&'static [u8]],",
        "    pub senders: &'static [&'static str],",
        "    pub accounts: &'static [AccountVector],",
        "    pub absent: &'static [&'static str],",
        "    pub storage: &'static [StorageVector],",
        "    pub block_hashes: &'static [(u64, &'static str)],",
        "    pub gas_used: u64,",
        "    pub blob_gas_used: u64,",
        "    pub receipts_root: &'static str,",
        "    pub logs_bloom: &'static str,",
        "    pub receipts: &'static [ReceiptVector],",
        "    pub post_accounts: &'static [PostAccountVector],",
        "    pub post_storage: &'static [StorageVector],",
        "}",
        "",
        "pub const NO_CODE: usize = 0xffff_ffff;",
        "",
        "pub const CODES: &[&[u8]] = &[",
    ]
    for name in code_names:
        lines.append('    b"%s",' % base64.b64encode(bytes.fromhex(replay.load_code(name))).decode())
    lines += ["];", "", "pub const BLOCKS: &[BlockVector] = &["]
    for number, record, prestate, (post_accounts, post_storage) in blocks:
        block = record["block"]
        lines.append("    BlockVector {")
        lines.append("        number: %d," % number)
        lines.append("        timestamp: %d," % int(block["timestamp"], 16))
        lines.append("        gas_limit: %d," % int(block["gasLimit"], 16))
        lines.append('        base_fee: "%s",' % replay.strip(block["baseFeePerGas"]))
        lines.append('        coinbase: "%s",' % replay.strip(block["miner"]))
        lines.append('        prevrandao: "%s",' % replay.strip(block["mixHash"]))
        lines.append('        parent_hash: "%s",' % replay.strip(block["parentHash"]))
        lines.append('        parent_beacon_block_root: "%s",' % replay.strip(block["parentBeaconBlockRoot"]))
        raws = [base64.b64encode(bytes.fromhex(replay.strip(raw))).decode() for raw in record["raw_transactions"]]
        lines.append("        transactions: %s," % quoted_bytes(raws))
        lines.append("        senders: %s," % quoted(replay.strip(tx["from"]) for tx in block["transactions"]))
        accounts = []
        absent = []
        for address, account in sorted(prestate["accounts"].items()):
            if account is None:
                absent.append(address)
            else:
                code = code_names.index(account["code"]) if account["code"] else None
                accounts.append('("%s", "%s", %d, %s)' % (address, account["balance"], account["nonce"],
                                                         "NO_CODE" if code is None else str(code)))
        lines.append("        accounts: &[%s]," % ", ".join(accounts))
        lines.append("        absent: %s," % quoted(absent))
        storage = []
        for address, entries in sorted(prestate["storage"].items()):
            for slot, value in sorted(entries.items()):
                storage.append('("%s", "%s", "%s")' % (address, slot, trimmed(int(value, 16))))
        lines.append("        storage: &[%s]," % ", ".join(storage))
        lines.append("        block_hashes: &[%s]," % ", ".join(
            '(%s, "%s")' % (key, value) for key, value in sorted(prestate["blockhashes"].items())))
        lines.append("        gas_used: %d," % int(block["gasUsed"], 16))
        lines.append("        blob_gas_used: %d," % int(block["blobGasUsed"], 16))
        lines.append('        receipts_root: "%s",' % replay.strip(block["receiptsRoot"]))
        lines.append('        logs_bloom: "%s",' % replay.strip(block["logsBloom"]))
        receipts = []
        for receipt in record["receipts"]:
            nonce = int(receipt["depositNonce"], 16) if receipt.get("depositNonce") is not None else -1
            version = (int(receipt["depositReceiptVersion"], 16)
                       if receipt.get("depositReceiptVersion") is not None else -1)
            receipts.append("(%d, %s, %d, %d, %d)" % (
                int(receipt["type"], 16), "true" if int(receipt["status"], 16) == 1 else "false",
                int(receipt["cumulativeGasUsed"], 16), nonce, version))
        lines.append("        receipts: &[%s]," % ", ".join(receipts))
        lines.append("        post_accounts: &[%s]," % ", ".join(
            '("%s", "%s", %d, "%s")' % (address, trimmed(after[0]), after[1], after[2])
            for address, after in post_accounts))
        lines.append("        post_storage: &[%s]," % ", ".join(
            '("%s", "%s", "%s")' % (address, slot, trimmed(value)) for address, slot, value in post_storage))
        lines.append("    },")
    lines.append("];")
    open(OUT, "w").write("\n".join(lines) + "\n")
    sys.stderr.write("%d blocks, %d codes, %d bytes\n" % (len(blocks), len(code_names), os.path.getsize(OUT)))


if __name__ == "__main__":
    main()
