"""Oracle for crates/chainspec. Run: python3 -I crates/chainspec/vectors/gen.py

Writes crates/chainspec/src/vectors.rs. Nothing here is typed from memory.

Constants are parsed at run time out of the official Base node checkout
(BASE_REPO; last generated at commit
9b2ddd64ae9bf68507e2f52aad1eb98b38e0bb50, upstream/main; first ported from v1.7.0, 0558628):

  crates/common/chains/src/config.rs           MAINNET / SEPOLIA ChainConfig literals,
                                               *_BERYL_ACTIVATION_ADMIN_ADDRESS
  crates/common/chains/src/upgrade.rs          into_eth_spec (test table
                                               check_base_upgrade_eth_spec_mapping),
                                               from_timestamp ladder
  crates/common/genesis/src/feature.rs         features! table (feature -> upgrade)
  crates/common/genesis/src/chain/upgrade.rs   BaseUpgrade variant order, EXECUTION_VARIANTS
  crates/common/genesis/src/schedule.rs        DenimTimestampSchedule (ported in src/denim.rs)
  crates/common/genesis/src/rollup.rs          DENIM_GAS_PARAMETER_SCALING_FACTOR,
                                               DENIM_MAX_SEQUENCER_DRIFT
  crates/common/genesis/src/params.rs          FeeConfig
  crates/common/consensus/src/predeploys.rs    Predeploys::ALL, SystemAddresses
  crates/common/consensus/src/base_time.rs     BaseTimePredeploy, BaseTimeUpdateTx
  crates/common/consensus/src/source.rs        BaseTimeDepositSource (domain 3)
  crates/common/consensus/src/extra/*.rs       Holocene / Jovian extraData layout
  crates/execution/chainspec/src/basefee.rs    decode_holocene_base_fee, compute_jovian_base_fee
  crates/execution/chainspec/src/spec.rs       next_block_base_fee dispatch on the parent timestamp
  crates/execution/consensus/src/lib.rs        header timestamp rules
  crates/consensus/derive/src/attributes/stateful.rs   Denim activation gas limit / denominator scaling
  alloy-eips 2.5.0 src/eip1559/helpers.rs      calc_next_block_base_fee

Chain data comes from a Base mainnet node (SW_BASE_RPC):
eth_getBlockByNumber over fixed block ranges. Each base fee case is a real parent header
and the real child's baseFeePerGas. Each Denim case is a real block number with its header
timestamp and the BaseTime deposit calldata (tx[1]).

The script also holds a small independent Python model of the base fee rule and the Denim
schedule and refuses to write vectors that the model cannot reproduce from the chain data.
"""

import json
import os
import re
import subprocess
import sys
import urllib.request

BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")

FORKS = [
    "Bedrock", "Regolith", "Canyon", "Delta", "Ecotone", "Fjord", "Granite", "Holocene",
    "PectraBlobSchedule", "Isthmus", "Jovian", "Azul", "Beryl", "Cobalt", "Denim", "Everest",
]
SPECS = ["MERGE", "SHANGHAI", "CANCUN", "PRAGUE", "OSAKA"]
FORK_FIELDS = {
    "Regolith": "regolith_timestamp", "Canyon": "canyon_timestamp", "Delta": "delta_timestamp",
    "Ecotone": "ecotone_timestamp", "Fjord": "fjord_timestamp", "Granite": "granite_timestamp",
    "Holocene": "holocene_timestamp", "PectraBlobSchedule": "pectra_blob_schedule_timestamp",
    "Isthmus": "isthmus_timestamp", "Jovian": "jovian_timestamp", "Azul": "azul_timestamp",
    "Beryl": "beryl_timestamp", "Cobalt": "cobalt_timestamp", "Denim": "denim_timestamp",
    "Everest": "everest_timestamp",
}
NUMBER_FIELDS = [
    "chain_id", "l1_chain_id", "block_time", "seq_window_size", "max_sequencer_drift",
    "channel_timeout", "bedrock_block", "genesis_l1_number", "genesis_l2_number", "genesis_l2_time",
    "genesis_gas_limit", "eip1559_elasticity", "eip1559_denominator", "eip1559_denominator_canyon",
]
UINT_FIELDS = ["genesis_overhead", "genesis_scalar"]
ADDRESS_FIELDS = [
    "genesis_batcher_address", "batch_inbox_address", "deposit_contract_address",
    "system_config_address", "protocol_versions_address", "unsafe_block_signer",
]
HASH_FIELDS = ["genesis_l1_hash", "genesis_l2_hash"]
CHAINS = [("MAINNET", 0), ("SEPOLIA", 1)]

BASE_FEE_RANGES = [
    (1, 40),
    (9101510, 40),
    (24828110, 40),
    (38950910, 40),
    (38952940, 40),
    (38953700, 30),
    (53556110, 40),
    (53558920, 20),
    (60000000, 40),
    (70002880, 40),
    (71990000, 40),
]
DENIM_RANGES = [(53556100, 60), (60000000, 12), (71990000, 12)]


def read(path):
    with open(os.path.join(BASE_REPO, path)) as handle:
        return handle.read()


def rpc_batch(requests):
    body = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(requests)]
    request = urllib.request.Request(RPC, json.dumps(body).encode(), {"content-type": "application/json"})
    replies = json.loads(urllib.request.urlopen(request, timeout=120).read())
    replies.sort(key=lambda reply: reply["id"])
    for reply in replies:
        if reply.get("result") is None:
            raise SystemExit("rpc failure: " + json.dumps(reply)[:300])
    return [reply["result"] for reply in replies]


def blocks(first, count, full):
    return rpc_batch([("eth_getBlockByNumber", [hex(n), full]) for n in range(first, first + count)])


def chain_literal(source, name):
    return re.search(r"const %s: ChainConfig = ChainConfig \{(.*?)\n\};" % name, source, re.S).group(1)


def raw_field(body, name):
    return re.search(r"\b%s: ([^\n]*),\n" % name, body).group(1)


def number(text):
    return int(text.replace("_", ""))


def optional_number(text):
    match = re.match(r"Some\((.*)\)$", text)
    if match:
        return number(match.group(1))
    if text != "None":
        raise SystemExit("unexpected optional: " + text)
    return None


def hex_bytes(text):
    return bytes.fromhex(re.search(r'"(?:0x)?([0-9a-fA-F]+)"', text).group(1))


def named_constant(source, name):
    pattern = r"pub const %s: (?:Address|B256) =\s*(?:address|b256)!\(\"(?:0x)?([0-9a-fA-F]+)\"\)" % name
    return bytes.fromhex(re.search(pattern, source).group(1))


def parse_chains():
    source = read("crates/common/chains/src/config.rs")
    parsed = {}
    for name, index in CHAINS:
        body = chain_literal(source, name)
        entry = {"forks": {}, "numbers": [], "addresses": [], "hashes": []}
        for fork, field in FORK_FIELDS.items():
            text = raw_field(body, field)
            entry["forks"][fork] = optional_number(text) if "Some" in text or text == "None" else number(text)
        for field in NUMBER_FIELDS:
            entry["numbers"].append(number(raw_field(body, field)))
        for field in UINT_FIELDS:
            entry["numbers"].append(int(re.search(r"uint!\(0x([0-9a-f]+)_U256\)", raw_field(body, field)).group(1), 16))
        for field in ADDRESS_FIELDS:
            entry["addresses"].append(hex_bytes(raw_field(body, field)))
        entry["addresses"].append(named_constant(source, name + "_BERYL_ACTIVATION_ADMIN_ADDRESS"))
        for field in HASH_FIELDS:
            entry["hashes"].append(hex_bytes(raw_field(body, field)))
        parsed[index] = entry
    return parsed


def parse_predeploys():
    source = read("crates/common/consensus/src/predeploys.rs")
    listing = re.search(r"pub const ALL: \[Address; (\d+)\] = \[(.*?)\];", source, re.S)
    names = re.findall(r"Self::([A-Z0-9_]+)", listing.group(2))
    if len(names) != int(listing.group(1)):
        raise SystemExit("predeploy count mismatch")
    table = [named_constant(source, name) for name in names]
    named = {}
    for name in ["SEQUENCER_FEE_VAULT", "BASE_FEE_VAULT", "L1_FEE_VAULT", "OPERATOR_FEE_VAULT", "L1_BLOCK_INFO",
                 "GAS_PRICE_ORACLE", "L2_TO_L1_MESSAGE_PASSER", "BASE_TIME", "DEPOSITOR_ACCOUNT"]:
        named[name] = named_constant(source, name)
    base_time = read("crates/common/consensus/src/base_time.rs")
    named["BASE_TIME_IMPLEMENTATION"] = named_constant(base_time, "IMPLEMENTATION_ADDRESS")
    hashes = {
        "BASE_TIME_IMPLEMENTATION_CODE_HASH": named_constant(base_time, "IMPLEMENTATION_CODE_HASH"),
        "BASE_TIME_PROXY_CODE_HASH": named_constant(base_time, "PROXY_CODE_HASH"),
    }
    selectors = {}
    for rust, name in [("SET", "SET_TIMESTAMP_MILLIS_PART_SELECTOR"), ("MILLIS_PART", "TIMESTAMP_MILLIS_PART_SELECTOR"),
                       ("MS", "TIMESTAMP_MS_SELECTOR")]:
        selectors[rust] = bytes.fromhex(re.search(r'pub const %s: \[u8; 4\] = hex!\("([0-9a-f]{8})"\)' % name, base_time).group(1))
    return table, named, hashes, selectors


def parse_features():
    source = read("crates/common/genesis/src/feature.rs")
    body = source[source.index("features! {\n") :]
    body = body[: body.index("\n}\n")]
    pairs = []
    fork = None
    for line in body.splitlines()[1:]:
        text = line.strip()
        if not text or text.startswith("//") or text.startswith("#"):
            continue
        opening = re.match(r"([A-Za-z]+) \{$", text)
        if opening:
            fork = opening.group(1)
            continue
        if text == "},":
            fork = None
            continue
        item = re.match(r"([A-Za-z0-9]+),$", text)
        if not item or fork is None:
            raise SystemExit("unexpected feature line: " + line)
        pairs.append((item.group(1), fork))
    return pairs


def parse_specs():
    source = read("crates/common/chains/src/upgrade.rs")
    table = source[source.index("fn check_base_upgrade_eth_spec_mapping") :]
    pairs = re.findall(r"\(BaseUpgrade::([A-Za-z]+), SpecId::([A-Z]+)\)", table[: table.index("for (")])
    return [(fork, spec) for fork, spec in pairs if fork != "Zenith"]


def parse_fork_order():
    source = read("crates/common/genesis/src/chain/upgrade.rs")
    body = source[source.index("pub const fn contract_id") :]
    body = body[: body.index("}\n    }")]
    order = re.findall(r"Self::([A-Za-z]+) =>", body)
    ladder = source[source.index("pub const EXECUTION_VARIANTS") :]
    ladder = re.findall(r"Self::([A-Za-z]+),", ladder[: ladder.index("];")])
    return order, ladder


def parse_rollup_constants():
    source = read("crates/common/genesis/src/rollup.rs")
    factor = int(re.search(r"DENIM_GAS_PARAMETER_SCALING_FACTOR: u32 = (\d+);", source).group(1))
    drift = re.search(r"DENIM_MAX_SEQUENCER_DRIFT: u64 = ([0-9 *]+);", source).group(1)
    product = 1
    for part in drift.split("*"):
        product *= int(part)
    schedule = read("crates/common/genesis/src/schedule.rs")
    interval = int(re.search(r"DENIM_BLOCK_INTERVAL_MILLIS: u64 = (\d+);", schedule).group(1))
    return factor, product, interval


def model_calc(gas_used, gas_limit, base_fee, denominator, elasticity):
    if elasticity == 0 or denominator == 0:
        return base_fee
    target = gas_limit // elasticity
    if target == 0 or gas_used == target:
        return base_fee
    if gas_used > target:
        return base_fee + max(1, base_fee * (gas_used - target) // (target * denominator))
    return max(0, base_fee - base_fee * (target - gas_used) // (target * denominator))


def model_next_base_fee(chain, parent, timestamp):
    forks = chain["forks"]
    numbers = dict(zip(NUMBER_FIELDS, chain["numbers"]))
    default_denominator = numbers["eip1559_denominator_canyon"] if timestamp >= forks["Canyon"] else numbers["eip1559_denominator"]
    default_elasticity = numbers["eip1559_elasticity"]
    extra = parent["extra"]
    if parent["timestamp"] >= forks["Jovian"]:
        assert len(extra) == 17 and extra[0] == 1
        denominator = int.from_bytes(extra[1:5], "big")
        elasticity = int.from_bytes(extra[5:9], "big")
        floor = int.from_bytes(extra[9:17], "big")
        if denominator == 0 and elasticity == 0:
            denominator, elasticity = default_denominator, default_elasticity
        used = max(parent["gas_used"], parent["blob_gas_used"] or 0)
        return max(floor, model_calc(used, parent["gas_limit"], parent["base_fee"], denominator, elasticity))
    if parent["timestamp"] >= forks["Holocene"]:
        assert len(extra) == 9 and extra[0] == 0
        denominator = int.from_bytes(extra[1:5], "big")
        elasticity = int.from_bytes(extra[5:9], "big")
        if denominator == 0 and elasticity == 0:
            denominator, elasticity = default_denominator, default_elasticity
        return model_calc(parent["gas_used"], parent["gas_limit"], parent["base_fee"], denominator, elasticity)
    return model_calc(parent["gas_used"], parent["gas_limit"], parent["base_fee"], default_denominator, default_elasticity)


def header_fields(block):
    blob = block.get("blobGasUsed")
    return {
        "number": int(block["number"], 16),
        "timestamp": int(block["timestamp"], 16),
        "gas_limit": int(block["gasLimit"], 16),
        "gas_used": int(block["gasUsed"], 16),
        "base_fee": int(block["baseFeePerGas"], 16),
        "blob_gas_used": None if blob is None else int(blob, 16),
        "extra": bytes.fromhex(block["extraData"][2:]),
    }


def base_fee_cases(chain):
    cases = []
    for first, count in BASE_FEE_RANGES:
        headers = [header_fields(block) for block in blocks(first, count + 1, False)]
        for parent, child in zip(headers, headers[1:]):
            if model_next_base_fee(chain, parent, child["timestamp"]) != child["base_fee"]:
                raise SystemExit("model disagrees with chain at block %d" % child["number"])
            cases.append((parent, child["timestamp"], child["base_fee"]))
    return cases


def model_millis(chain, interval, number_):
    numbers = dict(zip(NUMBER_FIELDS, chain["numbers"]))
    genesis = numbers["genesis_l2_time"]
    block_time = numbers["block_time"]
    activation = -((genesis - chain["forks"]["Denim"]) // block_time)
    if number_ < activation:
        return (genesis + number_ * block_time) * 1000
    return (genesis + activation * block_time) * 1000 + (number_ - activation) * interval


def denim_cases(chain, interval, selector):
    cases = []
    for first, count in DENIM_RANGES:
        for block in blocks(first, count, True):
            number_ = int(block["number"], 16)
            timestamp = int(block["timestamp"], 16)
            transactions = block["transactions"]
            calldata = None
            if len(transactions) > 1 and transactions[1]["type"] == "0x7e":
                data = bytes.fromhex(transactions[1]["input"][2:])
                if data[:4] == selector:
                    calldata = data
            millis = model_millis(chain, interval, number_)
            if millis // 1000 != timestamp:
                raise SystemExit("schedule model disagrees with chain at block %d" % number_)
            if calldata is not None and int.from_bytes(calldata[4:], "big") != millis % 1000:
                raise SystemExit("millis model disagrees with chain at block %d" % number_)
            if (calldata is not None) != (timestamp >= chain["forks"]["Denim"]):
                raise SystemExit("BaseTime deposit presence disagrees at block %d" % number_)
            cases.append((number_, timestamp, calldata))
    return cases


def rust_bytes(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def rust_option(value):
    return "None" if value is None else "Some(%d)" % value


def main():
    commit = subprocess.run(["git", "-C", BASE_REPO, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    chains = parse_chains()
    predeploys, named, hashes, selectors = parse_predeploys()
    features = parse_features()
    specs = parse_specs()
    order, ladder = parse_fork_order()
    factor, drift, interval = parse_rollup_constants()
    if [name for name in order if name != "Zenith"] != FORKS:
        raise SystemExit("BaseUpgrade order changed: " + ", ".join(order))

    genesis = rpc_batch([("eth_getBlockByNumber", ["0x0", False]), ("eth_chainId", [])])
    if bytes.fromhex(genesis[0]["hash"][2:]) != chains[0]["hashes"][1]:
        raise SystemExit("node genesis hash differs from config.rs")
    if int(genesis[1], 16) != chains[0]["numbers"][0]:
        raise SystemExit("node chain id differs from config.rs")
    if int(genesis[0]["timestamp"], 16) != dict(zip(NUMBER_FIELDS, chains[0]["numbers"]))["genesis_l2_time"]:
        raise SystemExit("node genesis time differs from config.rs")

    fee_cases = base_fee_cases(chains[0])
    schedule_cases = denim_cases(chains[0], interval, selectors["SET"])

    out = []
    emit = out.append
    emit("pub const FORK_TIMES: &[(u8, u8, Option<u64>)] = &[")
    for index in sorted(chains):
        for fork in FORKS[1:]:
            emit("    (%d, %d, %s)," % (index, FORKS.index(fork), rust_option(chains[index]["forks"][fork])))
    emit("];")
    emit("")
    emit("pub const CHAIN_NUMBERS: &[(u8, [u64; %d])] = &[" % (len(NUMBER_FIELDS) + len(UINT_FIELDS)))
    for index in sorted(chains):
        emit("    (%d, [%s])," % (index, ", ".join(str(value) for value in chains[index]["numbers"])))
    emit("];")
    emit("")
    emit("pub const CHAIN_ADDRESSES: &[(u8, [[u8; 20]; %d])] = &[" % (len(ADDRESS_FIELDS) + 1))
    for index in sorted(chains):
        emit("    (%d, [" % index)
        for address in chains[index]["addresses"]:
            emit("        %s," % rust_bytes(address))
        emit("    ]),")
    emit("];")
    emit("")
    emit("pub const CHAIN_HASHES: &[(u8, [[u8; 32]; 2])] = &[")
    for index in sorted(chains):
        emit("    (%d, [%s, %s])," % (index, rust_bytes(chains[index]["hashes"][0]), rust_bytes(chains[index]["hashes"][1])))
    emit("];")
    emit("")
    emit("pub const NODE_GENESIS_HASH: [u8; 32] = %s;" % rust_bytes(bytes.fromhex(genesis[0]["hash"][2:])))
    emit("")
    emit("pub const PREDEPLOY_TABLE: &[[u8; 20]] = &[")
    for address in predeploys:
        emit("    %s," % rust_bytes(address))
    emit("];")
    emit("")
    emit("pub const NAMED_ADDRESSES: [[u8; 20]; %d] = [" % len(named))
    for name in named:
        emit("    %s," % rust_bytes(named[name]))
    emit("];")
    emit("")
    emit("pub const NAMED_HASHES: [[u8; 32]; %d] = [" % len(hashes))
    for name in hashes:
        emit("    %s," % rust_bytes(hashes[name]))
    emit("];")
    emit("")
    emit("pub const BASE_TIME_SELECTORS: [[u8; 4]; 3] = [%s];" % ", ".join(rust_bytes(selectors[key]) for key in ["SET", "MILLIS_PART", "MS"]))
    emit("")
    emit("pub const DENIM_CONSTANTS: [u64; 3] = [%d, %d, %d];" % (factor, drift, interval))
    emit("")
    emit("pub const FEATURE_FORKS: &[(usize, u8)] = &[")
    for index, (_, fork) in enumerate(features):
        emit("    (%d, %d)," % (index, FORKS.index(fork)))
    emit("];")
    emit("")
    emit("pub const EVM_SPECS: &[(u8, u8)] = &[")
    for fork, spec in specs:
        emit("    (%d, %d)," % (FORKS.index(fork), SPECS.index(spec)))
    emit("];")
    emit("")
    emit("pub const EXECUTION_LADDER: &[u8] = &[%s];" % ", ".join(str(FORKS.index(name)) for name in ladder))
    emit("")
    emit("pub const BASE_FEE_CASES: &[(u64, u64, u64, u64, u64, Option<u64>, usize, [u8; 17], u64, u64)] = &[")
    for parent, timestamp, expected in fee_cases:
        extra = parent["extra"]
        if len(extra) > 17:
            raise SystemExit("extraData longer than 17 bytes at block %d" % parent["number"])
        emit("    (%d, %d, %d, %d, %d, %s, %d, %s, %d, %d)," % (
            parent["number"], parent["timestamp"], parent["gas_limit"], parent["gas_used"], parent["base_fee"],
            rust_option(parent["blob_gas_used"]), len(extra), rust_bytes(extra + bytes(17 - len(extra))), timestamp, expected))
    emit("];")
    emit("")
    emit("pub const DENIM_BLOCKS: &[(u64, u64, Option<[u8; 36]>)] = &[")
    for number_, timestamp, calldata in schedule_cases:
        emit("    (%d, %d, %s)," % (number_, timestamp, "None" if calldata is None else "Some(%s)" % rust_bytes(calldata)))
    emit("];")
    with open(OUT, "w") as handle:
        handle.write("\n".join(out) + "\n")
    sys.stderr.write("base repo %s: wrote %d base fee cases, %d denim blocks\n" % (commit, len(fee_cases), len(schedule_cases)))


main()
