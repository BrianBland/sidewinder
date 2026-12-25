import json
import os
import sys

NAMES = [
    ("prague/eip6110_deposits/deposits/deposit_high_count.json", "over_consensus_layer_payload_maximum"),
    ("ported_static/stCreate2/create2_first_byte_loop/create2_first_byte_loop.json", "secondHalf"),
    ("amsterdam/eip7928_block_level_access_lists/block_access_lists_eip8282/bal_builder_request_dequeue.json", "target_exceeded_from_eoa-deposit"),
    ("mpt/storage_trie_structure/delete_all_slots_empties_trie.json", "root_extension"),
    ("amsterdam/eip8037_state_creation_gas_cost_increase/state_gas_set_code/many_authorizations.json", ""),
    ("shanghai/eip4895_withdrawals/withdrawals/withdrawals_root.json", "n_withdrawals_16-valid_True"),
]

TAG_BYTES = 8


def head(first, size):
    if size < 56:
        return bytes([first + size])
    width = (size.bit_length() + 7) // 8
    return bytes([first + 55 + width]) + size.to_bytes(width, "big")


def rlp(value):
    if isinstance(value, list):
        body = b"".join(rlp(item) for item in value)
        return head(0xC0, len(body)) + body
    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 0x80:
        return value
    return head(0x80, len(value)) + value


def unhex(text):
    return bytes.fromhex(text[2:])


def number(text):
    return int(text, 16)


def access_list(accounts):
    out = []
    for it in accounts:
        out.append([
            unhex(it["address"]),
            [[number(slot["slot"]), [[number(c["blockAccessIndex"]), number(c["postValue"])] for c in slot["slotChanges"]]] for slot in it["storageChanges"]],
            [number(slot) for slot in it["storageReads"]],
            [[number(c["blockAccessIndex"]), number(c["postBalance"])] for c in it["balanceChanges"]],
            [[number(c["blockAccessIndex"]), number(c["postNonce"])] for c in it["nonceChanges"]],
            [[number(c["blockAccessIndex"]), unhex(c["newCode"])] for c in it["codeChanges"]],
        ])
    return out


def literal(raw):
    return 'b"' + "".join("\\x%02x" % byte for byte in raw) + '"'


def text(raw):
    return '"' + raw.hex() + '"'


def held(state, names):
    out = []
    for address, slots, whole in names:
        it = state.get(address)
        if it is None:
            out.append((address, None, [(slot, 0) for slot in slots]))
            continue
        words = {number(key): number(value) for key, value in it["storage"].items()}
        info = (number(it["nonce"]), number(it["balance"]), unhex(it["code"]) if whole else unhex(it["code"])[:TAG_BYTES])
        out.append((address, info, [(slot, words.get(slot, 0)) for slot in slots]))
    return out


def state_source(states):
    lines = []
    for address, info, slots in states:
        if info is None:
            shown = "None"
        else:
            nonce, balance, code = info
            shown = "Some((%d, %s, %s))" % (nonce, text(balance.to_bytes(32, "big")), literal(code))
        words = ", ".join("(%s, %s)" % (text(key.to_bytes(32, "big")), text(value.to_bytes(32, "big"))) for key, value in slots)
        lines.append("            Held { address: %s, info: %s, slots: &[%s] }," % (text(unhex(address)), shown, words))
    return "\n".join(lines)


def main():
    root = os.environ.get("EEST_BLOCKS")
    if root is None:
        sys.exit("set EEST_BLOCKS to the blockchain_tests directory of an execution-specs release that has Amsterdam")
    print("pub struct Held {")
    print("    pub address: &'static str,")
    print("    pub info: Option<(u64, &'static str, &'static [u8])>,")
    print("    pub slots: &'static [(&'static str, &'static str)],")
    print("}")
    print()
    print("pub struct Case {")
    print("    pub raw: &'static [u8],")
    print("    pub hash: &'static str,")
    print("    pub transactions: usize,")
    print("    pub gas_limit: u64,")
    print("    pub before: &'static [Held],")
    print("    pub after: &'static [Held],")
    print("}")
    print()
    print("pub const CASES: &[Case] = &[")
    for path, wanted in NAMES:
        tests = json.load(open(os.path.join(root, "for_amsterdam", path)))
        name = sorted(name for name in tests if wanted in name)[0]
        test = tests[name]
        block = test["blocks"][0]
        accounts = block["blockAccessList"]
        names = [(it["address"], [number(s["slot"]) for s in it["storageChanges"]] + [number(s) for s in it["storageReads"]], len(it["codeChanges"]) != 0) for it in accounts]
        header = block["blockHeader"]
        print("    Case {")
        print("        raw: %s," % literal(rlp(access_list(accounts))))
        print("        hash: %s," % text(unhex(header["blockAccessListHash"])))
        print("        transactions: %d," % len(block["transactions"]))
        print("        gas_limit: %d," % number(header["gasLimit"]))
        print("        before: &[")
        print(state_source(held(test["pre"], names)))
        print("        ],")
        print("        after: &[")
        print(state_source(held(test["postState"], names)))
        print("        ],")
        print("    },")
    print("];")


main()
