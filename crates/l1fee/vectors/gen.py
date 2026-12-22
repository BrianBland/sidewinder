"""Oracle for crates/l1fee. Run: python3 -I crates/l1fee/vectors/gen.py

Writes crates/l1fee/src/vectors.rs. Nothing here is typed from memory.

Semantics and constants are those of the official Base node checkout (BASE_REPO;
first ported from v1.7.0 0558628, last generated at upstream/main
9b2ddd64ae9bf68507e2f52aad1eb98b38e0bb50):

  crates/common/l1-fees/src/params.rs        L1FeeParams: data_gas, calculate_tx_l1_cost_{bedrock,
                                             ecotone,fjord}, operator_fee_charge_inner,
                                             jovian_da_footprint; STANDARD_TOKEN_COST,
                                             NON_ZERO_BYTE_MULTIPLIER_ISTANBUL,
                                             OPERATOR_FEE_SCALAR_DECIMAL, OPERATOR_FEE_JOVIAN_MULTIPLIER,
                                             PRE_REGOLITH_SIGNATURE_BYTES; data_gas unit tests
  crates/common/flz/src/flz.rs               NON_ZERO_BYTE_COST, L1_COST_FASTLZ_COEF, L1_COST_INTERCEPT,
                                             MIN_TX_SIZE_SCALED, tx_estimated_size_fjord, flz_compress_len
  crates/common/evm/src/l1block.rs           L1BlockInfo, operator_fee_refund, tx_cost, empty_ecotone_scalars;
                                             operator fee unit tests (transcribed below by regex)
  crates/execution/evm/src/l1.rs             parse_l1_info*, selectors, RethL1BlockInfo
  crates/common/consensus/src/info/*.rs      calldata layouts and lengths per version
  crates/execution/rpc/src/eth/receipt.rs    receipt fields: l1Fee, l1GasUsed (= data gas + overhead),
                                             blobGasUsed (= DA footprint from Jovian)
  crates/common/evm/src/executor/block_executor.rs   jovian_da_footprint_estimation, deposits exempt
  crates/common/chains/src/config.rs         mainnet activation timestamps (fork of each block)

Chain data:
  fixtures/large/b71990000.jsonl (tools/capture.py, 20 mainnet blocks; refetched over RPC when the
  file is absent): every non-deposit transaction with its receipt. Transactions longer than
  FIXTURE_TX_MAX_LEN bytes are emitted as their FastLZ length (LARGE_TX_CASES), which is all the
  Fjord formulas read, to keep the generated source small.
  A Base mainnet node (SW_BASE_RPC): eth_getBlockByNumber,
  eth_getBlockReceipts, eth_getRawTransactionByHash for older blocks of every fee era.
  An Ethereum mainnet node (SW_L1_RPC): eth_getBlockByNumber, to confirm the
  L1 number, hash, timestamp and base fee that each L1-info deposit carries. That node prunes old
  history, so only the deposits whose L1 block it still serves are confirmed (at least the fixture's).

Every per-transaction expectation is a receipt field served by the Base node. The script also
holds an independent Python model (big integers, its own FastLZ length) and refuses to write
vectors unless the model reproduces every receipt. The model alone supplies expectations only
where mainnet has no data: saturation at 256 bits, operator fees (mainnet scalars are zero),
pre-Regolith pricing and the first-Ecotone-block rule.
"""

import json
import os
import re
import subprocess
import sys
import urllib.request

BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
L1_RPC = os.environ.get("SW_L1_RPC") or sys.exit("set SW_L1_RPC to the JSON-RPC URL of an Ethereum mainnet node")
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
FIXTURE = os.path.join(HERE, "..", "..", "..", "fixtures", "large", "b71990000.jsonl")
FIXTURE_FIRST = 71990000
FIXTURE_COUNT = 20

FORKS = [
    "Bedrock", "Regolith", "Canyon", "Delta", "Ecotone", "Fjord", "Granite", "Holocene",
    "PectraBlobSchedule", "Isthmus", "Jovian", "Azul", "Beryl", "Cobalt", "Denim", "Everest",
]
LADDER = [
    ("Everest", "everest_timestamp"), ("Denim", "denim_timestamp"), ("Cobalt", "cobalt_timestamp"),
    ("Beryl", "beryl_timestamp"), ("Azul", "azul_timestamp"), ("Jovian", "jovian_timestamp"),
    ("Isthmus", "isthmus_timestamp"), ("Holocene", "holocene_timestamp"), ("Granite", "granite_timestamp"),
    ("Fjord", "fjord_timestamp"), ("Ecotone", "ecotone_timestamp"), ("Canyon", "canyon_timestamp"),
    ("Regolith", "regolith_timestamp"),
]
SAMPLED_BLOCKS = [
    5000000, 9101528, 11792526, 11792527, 11792528, 14000000, 16918926, 16918927, 16918928, 20000000,
    24828128, 30008526, 30008527, 30008528, 35000000, 38950926, 38950927, 38950928, 45000000, 46600928,
    53556128,
]
SAMPLED_TX_LIMIT = 8
SAMPLED_TX_MAX_LEN = 600
FIXTURE_TX_MAX_LEN = 200
RAW_PART_BYTES = 32768
MAX = (1 << 256) - 1
MASK32 = 0xFFFFFFFF


def read(path):
    with open(os.path.join(BASE_REPO, path)) as handle:
        return handle.read()


def rpc_batch(url, requests):
    if not requests:
        return []
    body = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(requests)]
    request = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json"})
    replies = json.loads(urllib.request.urlopen(request, timeout=120).read())
    replies.sort(key=lambda reply: reply["id"])
    for reply in replies:
        if reply.get("result") is None:
            raise SystemExit("rpc failure: " + json.dumps(reply)[:300])
    return [reply["result"] for reply in replies]


def constant(source, name):
    text = re.search(r"const %s: u64 = ([0-9_ *]+);" % name, source).group(1)
    product = 1
    for part in text.replace("_", "").split("*"):
        product *= int(part)
    return product


def load_constants():
    params = read("crates/common/l1-fees/src/params.rs")
    flz = read("crates/common/flz/src/flz.rs")
    names = {}
    for name in ["STANDARD_TOKEN_COST", "NON_ZERO_BYTE_MULTIPLIER_ISTANBUL", "OPERATOR_FEE_SCALAR_DECIMAL",
                 "OPERATOR_FEE_JOVIAN_MULTIPLIER", "PRE_REGOLITH_SIGNATURE_BYTES"]:
        names[name] = constant(params, name)
    for name in ["NON_ZERO_BYTE_COST", "L1_COST_FASTLZ_COEF", "L1_COST_INTERCEPT", "MIN_TX_SIZE_SCALED"]:
        names[name] = constant(flz, name)
    names["DEPOSIT_TX_TYPE"] = int(re.search(r"const DEPOSIT_TX_TYPE: u8 = 0x([0-9A-Fa-f]+);", params).group(1), 16)
    return names


def load_selectors():
    out = {}
    for version, name in [("Bedrock", "bedrock"), ("Ecotone", "ecotone"), ("Isthmus", "isthmus"), ("Jovian", "jovian")]:
        source = read("crates/common/consensus/src/info/%s.rs" % name)
        selector = re.search(r"L1_INFO_TX_SELECTOR: \[u8; 4\] = \[([^\]]+)\]", source).group(1)
        length = re.search(r"L1_INFO_TX_LEN: usize = ([0-9 +*]+);", source).group(1)
        out[version] = (bytes(int(part, 16) for part in selector.split(",")), eval(length, {"__builtins__": {}}))
    return out


def load_fork_times():
    source = read("crates/common/chains/src/config.rs")
    body = re.search(r"const MAINNET: ChainConfig = ChainConfig \{(.*?)\n\};", source, re.S).group(1)
    times = {}
    for fork, field in LADDER:
        text = re.search(r"\b%s: ([^\n]*),\n" % field, body).group(1)
        match = re.match(r"(?:Some\()?([0-9_]+)\)?$", text)
        times[fork] = int(match.group(1).replace("_", "")) if match else None
    return times


def fork_at(times, timestamp):
    for fork, _ in LADDER:
        if times[fork] is not None and timestamp >= times[fork]:
            return fork
    return "Bedrock"


def at_least(fork, other):
    return FORKS.index(fork) >= FORKS.index(other)


def flz_compress_len(data):
    def u24(index):
        return data[index] | (data[index + 1] << 8) | (data[index + 2] << 16)

    def slot(value):
        return ((value * 2654435769) >> 19) & 0x1FFF

    def literals(run, size):
        size += 0x21 * (run // 0x20)
        run %= 0x20
        return size + run + 1 if run else size

    table = [0] * 8192
    index = 2
    limit = len(data) - 13 if len(data) >= 13 else 0
    anchor = 0
    size = 0
    while index < limit:
        while True:
            sequence = u24(index)
            bucket = slot(sequence)
            reference = table[bucket]
            table[bucket] = index
            distance = index - reference
            if index >= limit:
                break
            index += 1
            if distance < 8192 and sequence == u24(reference):
                break
        if index >= limit:
            break
        index -= 1
        if index > anchor:
            size = literals(index - anchor, size)
        length = 0
        span = limit + 9 - (index + 3)
        while length < span:
            if data[reference + 3 + length] != data[index + 3 + length]:
                span = 0
            length += 1
        matched = length - 1
        size += 3 * (matched // 262)
        size += 3 if matched % 262 >= 6 else 2
        index += length
        table[slot(u24(index))] = index
        index += 1
        table[slot(u24(index))] = index
        index += 1
        anchor = index
    return literals(len(data) - anchor, size)


def sat(value):
    return MAX if value > MAX else value


class Model:
    def __init__(self, constants):
        self.c = constants

    def estimated_size(self, raw):
        scaled = max(0, flz_compress_len(raw) * self.c["L1_COST_FASTLZ_COEF"] - self.c["L1_COST_INTERCEPT"])
        return max(scaled, self.c["MIN_TX_SIZE_SCALED"])

    def tokens_gas(self, raw, fork):
        tokens = sum(1 if byte == 0 else self.c["NON_ZERO_BYTE_MULTIPLIER_ISTANBUL"] for byte in raw)
        if not at_least(fork, "Regolith"):
            tokens += self.c["PRE_REGOLITH_SIGNATURE_BYTES"] * self.c["NON_ZERO_BYTE_MULTIPLIER_ISTANBUL"]
        return tokens * self.c["STANDARD_TOKEN_COST"]

    def data_gas(self, raw, fork):
        if at_least(fork, "Fjord"):
            return self.estimated_size(raw) * self.c["NON_ZERO_BYTE_COST"] // 1000000
        return self.tokens_gas(raw, fork)

    def scalar(self, info):
        return info["l1_fee_scalar"] if info["version"] == "Bedrock" else info["base_fee_scalar"]

    def fee_scaled(self, info):
        calldata = sat(sat(info["base_fee"] * self.c["NON_ZERO_BYTE_COST"]) * self.scalar(info))
        blob = sat(info["blob_base_fee"] * info["blob_base_fee_scalar"])
        return sat(calldata + blob)

    def bedrock(self, info, raw, fork):
        gas = sat(self.tokens_gas(raw, fork) + info["overhead"])
        return sat(sat(gas * info["base_fee"]) * self.scalar(info)) // 1000000

    def fee(self, info, raw, fork, empty_scalars=None):
        if len(raw) == 0 or raw[0] == self.c["DEPOSIT_TX_TYPE"]:
            return 0
        if at_least(fork, "Fjord"):
            return sat(self.estimated_size(raw) * self.fee_scaled(info)) // 1000000000000
        if at_least(fork, "Ecotone"):
            if empty_scalars is None:
                empty_scalars = info["version"] == "Bedrock" or (info["base_fee_scalar"] == 0 and info["blob_base_fee_scalar"] == 0)
            if empty_scalars:
                return self.bedrock(info, raw, fork)
            return sat(self.fee_scaled(info) * self.tokens_gas(raw, fork)) // (1000000 * self.c["NON_ZERO_BYTE_COST"])
        return self.bedrock(info, raw, fork)

    def gas_used(self, info, raw, fork):
        return min(sat(self.data_gas(raw, fork) + info["overhead"]), (1 << 128) - 1)

    def da_footprint(self, raw, scalar):
        return min(self.estimated_size(raw) // 1000000 * scalar, (1 << 64) - 1)

    def operator_fee(self, scalar, constant_, gas, fork):
        if at_least(fork, "Jovian"):
            return gas * scalar * self.c["OPERATOR_FEE_JOVIAN_MULTIPLIER"] + constant_
        return gas * scalar // self.c["OPERATOR_FEE_SCALAR_DECIMAL"] + constant_


def parse_info(calldata, selectors):
    def word(at):
        return int.from_bytes(calldata[at:at + 32], "big")

    def part(at, size):
        return int.from_bytes(calldata[at:at + size], "big")

    version = None
    for name, (selector, length) in selectors.items():
        if calldata[:4] == selector:
            if len(calldata) != length:
                raise SystemExit("unexpected L1 info length")
            version = name
    if version is None:
        raise SystemExit("unexpected L1 info selector " + calldata[:4].hex())
    info = {"version": version, "overhead": 0, "l1_fee_scalar": 0, "blob_base_fee": 0, "base_fee_scalar": 0,
            "blob_base_fee_scalar": 0, "operator_fee_scalar": 0, "operator_fee_constant": 0, "da_scalar": 0}
    if version == "Bedrock":
        info.update(number=word(4) & (2**64 - 1), time=word(36) & (2**64 - 1), base_fee=word(68),
                    hash=calldata[100:132], sequence=word(132) & (2**64 - 1), batcher=calldata[164:196],
                    overhead=word(196), l1_fee_scalar=word(228))
        return info
    info.update(base_fee_scalar=part(4, 4), blob_base_fee_scalar=part(8, 4), sequence=part(12, 8), time=part(20, 8),
                number=part(28, 8), base_fee=word(36), blob_base_fee=word(68), hash=calldata[100:132],
                batcher=calldata[132:164])
    info["l1_fee_scalar"] = info["base_fee_scalar"]
    if version in ("Isthmus", "Jovian"):
        info.update(operator_fee_scalar=part(164, 4), operator_fee_constant=part(168, 8))
    if version == "Jovian":
        info["da_scalar"] = part(176, 2)
    return info


def optional_hex(receipt, key):
    value = receipt.get(key)
    return None if value is None else int(value, 16)


def check_info_against_receipt(info, receipt, fork, number):
    def expect(key, value):
        got = optional_hex(receipt, key)
        if got is not None and got != value:
            raise SystemExit("block %d: receipt %s=%d but calldata says %d" % (number, key, got, value))
        return got is not None

    if not expect("l1GasPrice", info["base_fee"]):
        raise SystemExit("block %d: receipt has no l1GasPrice" % number)
    if info["version"] != "Bedrock":
        if not expect("l1BaseFeeScalar", info["base_fee_scalar"]):
            raise SystemExit("block %d: receipt has no l1BaseFeeScalar" % number)
        if not expect("l1BlobBaseFee", info["blob_base_fee"]):
            raise SystemExit("block %d: receipt has no l1BlobBaseFee" % number)
        if not expect("l1BlobBaseFeeScalar", info["blob_base_fee_scalar"]):
            raise SystemExit("block %d: receipt has no l1BlobBaseFeeScalar" % number)
    if info["version"] == "Jovian":
        if not expect("daFootprintGasScalar", info["da_scalar"]):
            raise SystemExit("block %d: receipt has no daFootprintGasScalar" % number)
    expect("operatorFeeScalar", info["operator_fee_scalar"])
    expect("operatorFeeConstant", info["operator_fee_constant"])


def check_infos_against_l1(infos):
    body = [{"jsonrpc": "2.0", "id": i, "method": "eth_getBlockByNumber", "params": [hex(info["number"]), False]}
            for i, info in enumerate(infos)]
    request = urllib.request.Request(L1_RPC, json.dumps(body).encode(), {"content-type": "application/json"})
    replies = json.loads(urllib.request.urlopen(request, timeout=120).read())
    replies.sort(key=lambda reply: reply["id"])
    confirmed = 0
    for info, reply in zip(infos, replies):
        header = reply.get("result")
        if header is None:
            if "pruned" not in json.dumps(reply):
                raise SystemExit("L1 rpc failure: " + json.dumps(reply)[:300])
            continue
        if bytes.fromhex(header["hash"][2:]) != info["hash"]:
            raise SystemExit("L1 hash mismatch at L1 block %d" % info["number"])
        if int(header["timestamp"], 16) != info["time"]:
            raise SystemExit("L1 timestamp mismatch at L1 block %d" % info["number"])
        if int(header["baseFeePerGas"], 16) != info["base_fee"]:
            raise SystemExit("L1 base fee mismatch at L1 block %d" % info["number"])
        confirmed += 1
    if confirmed < FIXTURE_COUNT:
        raise SystemExit("the L1 node confirmed only %d L1-info deposits" % confirmed)
    return confirmed


def fixture_blocks():
    if os.path.exists(FIXTURE):
        with open(FIXTURE) as handle:
            records = [json.loads(line) for line in handle if line.strip()]
        records.sort(key=lambda record: record["number"])
        if [record["number"] for record in records] != list(range(FIXTURE_FIRST, FIXTURE_FIRST + FIXTURE_COUNT)):
            raise SystemExit("unexpected fixture contents")
        return [(record["block"], [bytes.fromhex(raw[2:]) for raw in record["raw_transactions"]], record["receipts"])
                for record in records]
    return [fetch_block(number, None, None) for number in range(FIXTURE_FIRST, FIXTURE_FIRST + FIXTURE_COUNT)]


def fetch_block(number, limit, max_len):
    block, receipts = rpc_batch(RPC, [("eth_getBlockByNumber", [hex(number), True]), ("eth_getBlockReceipts", [hex(number)])])
    hashes = [transaction["hash"] for transaction in block["transactions"]]
    raws = rpc_batch(RPC, [("eth_getRawTransactionByHash", [value]) for value in hashes])
    return block, [bytes.fromhex(raw[2:]) for raw in raws], receipts


def rust_bytes(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def word_bytes(value):
    return rust_bytes(value.to_bytes(32, "big"))


def reference_operator_cases():
    source = read("crates/common/evm/src/l1block.rs")
    body = source[source.index("fn test_operator_fee_charge_formulas") :]
    body = body[: body.index("#[test]")]
    scalar = int(re.search(r"operator_fee_scalar: Some\(U256::from\(([0-9_]+)u64\)\)", body).group(1).replace("_", ""))
    constant_ = int(re.search(r"operator_fee_constant: Some\(U256::from\(([0-9_]+)u64\)\)", body).group(1).replace("_", ""))
    calls = re.findall(r"U256::from\(([0-9_]+)u64\),\s*BaseSpecId::new\(BaseUpgrade::(\w+)\),\s*\);\s*assert_eq!\(\w+, U256::from\(([0-9_]+)u64\)\);", body)
    if len(calls) != 2:
        raise SystemExit("operator fee reference test changed")
    charge = [(scalar, constant_, int(gas.replace("_", "")), fork, int(expected.replace("_", ""))) for gas, fork, expected in calls]
    body = source[source.index("fn test_operator_fee_refund") :]
    limit = int(re.search(r"Gas::new\((\d+)\)", body).group(1))
    scalar = int(re.search(r"operator_fee_scalar: Some\(U256::from\((\d+)\)\)", body).group(1))
    constant_ = int(re.search(r"operator_fee_constant: Some\(U256::from\((\d+)\)\)", body).group(1))
    fork = re.search(r"operator_fee_refund\(&gas, BaseSpecId::new\(BaseUpgrade::(\w+)\)\)", body).group(1)
    expected = int(re.search(r"assert_eq!\(refunded, U256::from\((\d+)\)\)", body).group(1))
    return charge, [(scalar, constant_, limit, 0, fork, expected)]


def reference_data_gas_cases():
    source = read("crates/common/l1-fees/src/params.rs")
    cases = []
    for body in re.findall(r"fn data_gas_\w+\(\) \{(.*?)\n    \}", source, re.S):
        raw = bytes.fromhex(re.search(r'bytes!\("([0-9A-Fa-f]+)"\)', body).group(1))
        for fork, expected in re.findall(r"data_gas\(&input, BaseUpgrade::(\w+)\), U256::from\((\d+)\)", body):
            cases.append((raw, fork, int(expected)))
    if len(cases) < 4:
        raise SystemExit("data gas reference tests changed")
    return cases


def main():
    commit = subprocess.run(["git", "-C", BASE_REPO, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    constants = load_constants()
    selectors = load_selectors()
    times = load_fork_times()
    model = Model(constants)

    sources = []
    for number in SAMPLED_BLOCKS:
        sources.append((fetch_block(number, SAMPLED_TX_LIMIT, SAMPLED_TX_MAX_LEN), SAMPLED_TX_LIMIT, SAMPLED_TX_MAX_LEN))
    for record in fixture_blocks():
        sources.append((record, None, FIXTURE_TX_MAX_LEN))

    blob = bytearray()
    infos = []
    info_rows = []
    tx_rows = []
    large_rows = []
    era_counts = {}
    for (block, raws, receipts), limit, max_len in sources:
        number = int(block["number"], 16)
        timestamp = int(block["timestamp"], 16)
        fork = fork_at(times, timestamp)
        transactions = block["transactions"]
        if len(transactions) != len(raws) or len(receipts) != len(raws):
            raise SystemExit("block %d: inconsistent lengths" % number)
        if raws[0][0] != constants["DEPOSIT_TX_TYPE"]:
            raise SystemExit("block %d: first transaction is not a deposit" % number)
        calldata = bytes.fromhex(transactions[0]["input"][2:])
        info = parse_info(calldata, selectors)
        check_info_against_receipt(info, receipts[0], fork, number)
        info_index = len(infos)
        infos.append(info)
        info_rows.append((number, fork, len(blob), len(calldata), info))
        blob += calldata

        footprint_total = 0
        taken = 0
        for raw, receipt in zip(raws, receipts):
            if raw[0] == constants["DEPOSIT_TX_TYPE"]:
                continue
            expected_fee = int(receipt["l1Fee"], 16)
            expected_gas = int(receipt["l1GasUsed"], 16)
            if model.fee(info, raw, fork) != expected_fee:
                raise SystemExit("block %d: model l1Fee differs from receipt %s" % (number, receipt["transactionHash"]))
            if model.gas_used(info, raw, fork) != expected_gas:
                raise SystemExit("block %d: model l1GasUsed differs from receipt %s" % (number, receipt["transactionHash"]))
            footprint = None
            if at_least(fork, "Jovian"):
                footprint = int(receipt["blobGasUsed"], 16)
                if model.da_footprint(raw, info["da_scalar"]) != footprint:
                    raise SystemExit("block %d: model DA footprint differs from receipt %s" % (number, receipt["transactionHash"]))
                footprint_total += footprint
            if limit is None and len(raw) > max_len:
                if not at_least(fork, "Fjord") or info["overhead"] != 0:
                    raise SystemExit("block %d: large fixture transaction outside the FastLZ era" % number)
                large_rows.append((info_index, flz_compress_len(raw), expected_fee, expected_gas, footprint))
                continue
            if limit is not None and (taken >= limit or len(raw) > max_len):
                continue
            taken += 1
            tx_rows.append((info_index, len(blob), len(raw), expected_fee, expected_gas, footprint))
            blob += raw
            key = (fork, info["version"])
            era_counts[key] = era_counts.get(key, 0) + 1
        if at_least(fork, "Jovian") and info["version"] == "Jovian":
            if int(block["blobGasUsed"], 16) != footprint_total:
                raise SystemExit("block %d: header blobGasUsed is not the sum of DA footprints" % number)
    confirmed = check_infos_against_l1(infos)

    samples = [(row[1], row[2]) for row in tx_rows if row[2] <= 400][:6]
    sample_raws = [bytes(blob[offset:offset + length]) for offset, length in samples]
    sample_rows = [(len(blob) + sum(len(r) for r in sample_raws[:i]), len(r)) for i, r in enumerate(sample_raws)]
    edge_raws = [b"", bytes([constants["DEPOSIT_TX_TYPE"], 1, 2]), bytes(3), bytes([0xFA, 0xCA, 0xDE])]
    reference_gas = reference_data_gas_cases()

    synthetic = []
    words = [0, 1, (1 << 64) - 1, 1 << 64, (1 << 128) - 1, 1 << 128, (1 << 192) + 12345, MAX]
    small = [0, 1, 1368, MASK32]
    seed = 0x9E3779B97F4A7C15
    def step():
        nonlocal seed
        seed ^= (seed << 13) & ((1 << 64) - 1)
        seed ^= seed >> 7
        seed ^= (seed << 17) & ((1 << 64) - 1)
        return seed
    candidates = sample_raws + edge_raws
    for version in ["Bedrock", "Ecotone", "Isthmus", "Jovian"]:
        for fork in ["Bedrock", "Regolith", "Ecotone", "Fjord", "Jovian"]:
            for _ in range(10):
                info = {
                    "version": version,
                    "base_fee": words[step() % len(words)],
                    "blob_base_fee": 0 if version == "Bedrock" else words[step() % len(words)],
                    "overhead": words[step() % len(words)] if version == "Bedrock" else 0,
                    "l1_fee_scalar": words[step() % len(words)] if version == "Bedrock" else 0,
                    "base_fee_scalar": 0 if version == "Bedrock" else small[step() % len(small)],
                    "blob_base_fee_scalar": 0 if version == "Bedrock" else small[step() % len(small)],
                }
                if version != "Bedrock":
                    info["l1_fee_scalar"] = info["base_fee_scalar"]
                raw_index = step() % len(candidates)
                raw = candidates[raw_index]
                synthetic.append((info, raw_index, fork, model.fee(info, raw, fork), model.gas_used(info, raw, fork)))

    first_ecotone = None
    for number, fork, offset, length, info in info_rows:
        if fork == "Ecotone" and info["version"] == "Bedrock":
            first_ecotone = (offset, length, info)
    if first_ecotone is None:
        raise SystemExit("no Bedrock-format L1 info in an Ecotone block among the samples")
    first_ecotone_rows = []
    for raw, (offset, length) in zip(sample_raws, sample_rows):
        fee = model.fee(first_ecotone[2], raw, "Ecotone")
        if fee != model.bedrock(first_ecotone[2], raw, "Ecotone") or fee == 0:
            raise SystemExit("first Ecotone block rule is not exercised")
        first_ecotone_rows.append((offset, length, fee))

    charge_reference, refund_reference = reference_operator_cases()
    for scalar, constant_, gas, fork, expected in charge_reference:
        if model.operator_fee(scalar, constant_, gas, fork) != expected:
            raise SystemExit("model disagrees with the reference operator fee test")
    for scalar, constant_, limit, spent, fork, expected in refund_reference:
        if model.operator_fee(scalar, constant_, limit, fork) - model.operator_fee(scalar, constant_, spent, fork) != expected:
            raise SystemExit("model disagrees with the reference operator fee refund test")
    operator_rows = list(charge_reference)
    for fork in ["Holocene", "Isthmus", "Jovian", "Denim"]:
        for scalar in [0, 1, 999999, 1000000, MASK32]:
            for constant_ in [0, 7, (1 << 64) - 1]:
                for gas in [0, 21000, 30000000, (1 << 64) - 1]:
                    operator_rows.append((scalar, constant_, gas, fork, model.operator_fee(scalar, constant_, gas, fork)))
    for raw, fork, expected in reference_gas:
        if model.data_gas(raw, fork) != expected:
            raise SystemExit("model disagrees with the reference data gas test")

    extra = bytearray()
    for raw in sample_raws:
        extra += raw
    edge_rows = []
    for raw in edge_raws:
        edge_rows.append((len(blob) + len(extra), len(raw)))
        extra += raw
    gas_rows = []
    for raw, fork, expected in reference_gas:
        gas_rows.append((len(blob) + len(extra), len(raw), fork, expected))
        extra += raw
    candidate_rows = sample_rows + edge_rows
    blob += extra

    out = []
    emit = out.append
    emit("pub const CONSTANTS: [u64; 10] = [%s];" % ", ".join(str(constants[name]) for name in [
        "DEPOSIT_TX_TYPE", "STANDARD_TOKEN_COST", "NON_ZERO_BYTE_MULTIPLIER_ISTANBUL", "NON_ZERO_BYTE_COST",
        "PRE_REGOLITH_SIGNATURE_BYTES", "OPERATOR_FEE_SCALAR_DECIMAL", "OPERATOR_FEE_JOVIAN_MULTIPLIER",
        "L1_COST_FASTLZ_COEF", "L1_COST_INTERCEPT", "MIN_TX_SIZE_SCALED"]))
    emit("")
    emit("pub const SELECTORS: [([u8; 4], usize); 4] = [%s];" % ", ".join(
        "(%s, %d)" % (rust_bytes(selectors[name][0]), selectors[name][1]) for name in ["Bedrock", "Ecotone", "Isthmus", "Jovian"]))
    emit("")
    emit("pub const INFO_CASES: &[(u64, u8, usize, usize, u8, [u64; 8])] = &[")
    for number, fork, offset, length, info in info_rows:
        emit("    (%d, %d, %d, %d, %d, [%d, %d, %d, %d, %d, %d, %d, %d])," % (
            number, FORKS.index(fork), offset, length, ["Bedrock", "Ecotone", "Isthmus", "Jovian"].index(info["version"]),
            info["number"], info["time"], info["sequence"], info["base_fee_scalar"], info["blob_base_fee_scalar"],
            info["operator_fee_scalar"], info["operator_fee_constant"], info["da_scalar"]))
    emit("];")
    emit("")
    emit("pub const INFO_WORDS: &[[[u8; 32]; 6]] = &[")
    for number, fork, offset, length, info in info_rows:
        emit("    [%s, %s, %s, %s, %s, %s]," % (
            word_bytes(info["base_fee"]), word_bytes(info["blob_base_fee"]), rust_bytes(info["hash"]),
            rust_bytes(info["batcher"]), word_bytes(info["overhead"]), word_bytes(info["l1_fee_scalar"])))
    emit("];")
    emit("")
    emit("pub const NO_FOOTPRINT: u64 = 0xffff_ffff_ffff_ffff;")
    emit("")
    emit("pub const TX_CASES: &[(usize, usize, usize, u128, u128, u64)] = &[")
    for info_index, offset, length, fee, gas, footprint in tx_rows:
        emit("    (%d, %d, %d, %d, %d, %s)," % (info_index, offset, length, fee, gas, "NO_FOOTPRINT" if footprint is None else str(footprint)))
    emit("];")
    emit("")
    emit("pub const LARGE_TX_CASES: &[(usize, u32, u128, u128, u64)] = &[")
    for info_index, size, fee, gas, footprint in large_rows:
        emit("    (%d, %d, %d, %d, %s)," % (info_index, size, fee, gas, "NO_FOOTPRINT" if footprint is None else str(footprint)))
    emit("];")
    emit("")
    emit("pub const CANDIDATES: &[(usize, usize)] = &[%s];" % ", ".join("(%d, %d)" % row for row in candidate_rows))
    emit("")
    emit("pub const SYNTHETIC_CASES: &[(u8, u8, usize, [[u8; 32]; 4], [u32; 2], [u8; 32], u128)] = &[")
    for info, raw_index, fork, fee, gas in synthetic:
        emit("    (%d, %d, %d, [%s, %s, %s, %s], [%d, %d], %s, %d)," % (
            ["Bedrock", "Ecotone", "Isthmus", "Jovian"].index(info["version"]), FORKS.index(fork), raw_index,
            word_bytes(info["base_fee"]), word_bytes(info["blob_base_fee"]), word_bytes(info["overhead"]),
            word_bytes(info["l1_fee_scalar"]), info["base_fee_scalar"], info["blob_base_fee_scalar"], word_bytes(fee), gas))
    emit("];")
    emit("")
    emit("pub const FIRST_ECOTONE_INFO: (usize, usize) = (%d, %d);" % (first_ecotone[0], first_ecotone[1]))
    emit("")
    emit("pub const FIRST_ECOTONE_CASES: &[(usize, usize, u128)] = &[%s];" % ", ".join("(%d, %d, %d)" % row for row in first_ecotone_rows))
    emit("")
    emit("pub const DATA_GAS_CASES: &[(usize, usize, u8, u64)] = &[%s];" % ", ".join(
        "(%d, %d, %d, %d)" % (offset, length, FORKS.index(fork), expected) for offset, length, fork, expected in gas_rows))
    emit("")
    emit("pub const OPERATOR_FEE_CASES: &[(u32, u64, u64, u8, u128)] = &[")
    for scalar, constant_, gas, fork, expected in operator_rows:
        emit("    (%d, %d, %d, %d, %d)," % (scalar, constant_, gas, FORKS.index(fork), expected))
    emit("];")
    emit("")
    emit("pub const OPERATOR_REFUND_CASES: &[(u32, u64, u64, u64, u8, u128)] = &[")
    for scalar, constant_, limit, spent, fork, expected in refund_reference:
        emit("    (%d, %d, %d, %d, %d, %d)," % (scalar, constant_, limit, spent, FORKS.index(fork), expected))
    emit("];")
    emit("")
    emit("pub const RAW_PARTS: &[&[u8]] = &[")
    for part_start in range(0, len(blob), RAW_PART_BYTES):
        part = blob[part_start:part_start + RAW_PART_BYTES]
        emit("    &[")
        for start in range(0, len(part), 32):
            emit("        " + ", ".join("0x%02x" % byte for byte in part[start:start + 32]) + ",")
        emit("    ],")
    emit("];")
    with open(OUT, "w") as handle:
        handle.write("\n".join(out) + "\n")
    summary = ", ".join("%s/%s:%d" % (fork, version, count) for (fork, version), count in sorted(era_counts.items(), key=lambda item: FORKS.index(item[0][0])))
    sys.stderr.write("base repo %s: %d infos (%d confirmed by the L1 node), %d transactions (%s), %d more by FastLZ length, %d raw bytes\n" % (
        commit, len(info_rows), confirmed, len(tx_rows), summary, len(large_rows), len(blob)))


main()
