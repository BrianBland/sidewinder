import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "tests", "engine_ethereum_vectors.rs")
SOURCE = "ethereum/execution-specs blockchain_tests_engine, release tests-v21.0.3"
CASES = [
    "for_osaka/cancun/eip4844_blobs/blob_txs/blob_tx_attribute_value_opcode.json",
    "for_osaka/mpt/account_trie_structure/resurrection_via_withdrawal.json",
    "for_amsterdam/cancun/eip4844_blobs/blob_txs/blob_tx_attribute_value_opcode.json",
    "for_amsterdam/amsterdam/eip8282_builder_execution_requests/eip_mainnet/eip_8282.json",
    "for_amsterdam/amsterdam/eip7928_block_level_access_lists/block_access_lists_eip4895/bal_withdrawal_largest_amount.json",
]
REQUESTS_FOLDER = "for_prague/prague/eip7002_el_triggerable_withdrawals"


def valid(folder, name, want=lambda params: True):
    cases = json.load(open(os.path.join(folder, name)))
    for key in sorted(cases):
        for payload in cases[key]["engineNewPayloads"]:
            if "validationError" not in payload and want(payload["params"]):
                return payload
    return None


def with_requests(folder):
    for base, folders, files in os.walk(os.path.join(folder, REQUESTS_FOLDER)):
        folders.sort()
        for name in sorted(files):
            path = os.path.relpath(os.path.join(base, name), folder)
            found = valid(folder, path, lambda params: params[3] and params[0]["transactions"])
            if found and len(json.dumps(found["params"])) < 20000:
                return found
    sys.exit("no payload with requests")


def main():
    folder = os.environ.get("EEST_ENGINE")
    if not folder:
        sys.exit("set EEST_ENGINE")
    payloads = [with_requests(folder)] + [valid(folder, name) for name in CASES]
    out = [f'pub const SOURCE: &[u8] = b"{SOURCE}";\n\n', "pub const PAYLOADS: &[(u8, &[u8])] = &[\n"]
    for payload in payloads:
        text = json.dumps(payload["params"], separators=(",", ":"))
        assert len(text) < 65536 and '"#' not in text
        out.append(f'    ({payload["newPayloadVersion"]}, br#"{text}"#),\n')
    out.append("];\n")
    open(OUTPUT, "w").write("".join(out))
    print([(payload["newPayloadVersion"], len(payload["params"][0]["transactions"]), len(payload["params"][1]), len(payload["params"][3])) for payload in payloads])


main()
