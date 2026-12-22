import json
import os
import re
import subprocess
import sys
import urllib.request

RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
HERE = os.path.dirname(os.path.abspath(__file__))
SIGS = os.path.join(os.path.dirname(HERE), "src", "sigs.rs")
OUT = os.path.join(os.path.dirname(HERE), "src", "vectors.rs")
PINNED_BLOCK = os.environ.get("SW_NATIVE_BLOCK", "")
TX_GAS = 6_000_000
SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

ACTIVATION = "0x8453000000000000000000000000000000000001"
POLICY = "0x8453000000000000000000000000000000000002"
FACTORY = "0xb20f000000000000000000000000000000000000"
NONCE = "0x813000000000000000000000000000000000aa01"
TXCTX = "0x813000000000000000000000000000000000aa02"
ADMIN = "0xa11ce00000000000000000000000000000000001"
ALICE = "0xa11ce00000000000000000000000000000000002"
BOB = "0xb0b0000000000000000000000000000000000003"
CAROL = "0xca40100000000000000000000000000000000004"
DAVE = "0xda5e000000000000000000000000000000000005"
STATIC_PROBE = "0x5ca71c0000000000000000000000000000000006"
DELEGATE_PROBE = "0xde1e9a7e00000000000000000000000000000007"
ZERO = "0x" + "00" * 20
MODE_CALL, MODE_STATIC, MODE_DELEGATE = 0, 1, 2


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        answer = json.loads(response.read())
    if "error" in answer:
        raise SystemExit("rpc error %s: %s" % (method, answer["error"]))
    return answer["result"]


def cast(*args):
    return subprocess.run(["cast"] + list(args), check=True, capture_output=True, text=True).stdout.strip()


SELECTORS = {}


def selector(signature):
    if signature not in SELECTORS:
        SELECTORS[signature] = bytes.fromhex(cast("sig", signature)[2:])
    return SELECTORS[signature]


def keccak(data):
    return bytes.fromhex(cast("keccak", "0x" + data.hex())[2:])


def split_types(text):
    out, depth, current = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        if ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(current)
            current = ""
        else:
            current += ch
    if current:
        out.append(current)
    return out


def is_dynamic(kind):
    if kind.endswith("[]") or kind in ("string", "bytes"):
        return True
    if kind.startswith("("):
        return any(is_dynamic(part) for part in split_types(kind[1:-1]))
    return False


def word(value):
    return value.to_bytes(32, "big")


def encode_one(kind, value):
    if kind.endswith("[]"):
        inner = kind[:-2]
        return word(len(value)) + encode_tuple([inner] * len(value), value)
    if kind.startswith("("):
        return encode_tuple(split_types(kind[1:-1]), value)
    if kind in ("string", "bytes"):
        raw = value.encode() if isinstance(value, str) and kind == "string" else as_bytes(value)
        return word(len(raw)) + raw + b"\x00" * (-len(raw) % 32)
    if kind == "address":
        return b"\x00" * 12 + as_bytes(value)
    if kind == "bool":
        return word(1 if value else 0)
    if kind.startswith("bytes"):
        raw = as_bytes(value)
        return raw + b"\x00" * (32 - len(raw))
    return word(value)


def as_bytes(value):
    if isinstance(value, bytes):
        return value
    return bytes.fromhex(value[2:])


def encode_tuple(kinds, values):
    heads, tails = [], []
    head_size = 32 * len(kinds)
    for kind, value in zip(kinds, values):
        encoded = encode_one(kind, value)
        if is_dynamic(kind):
            heads.append(None)
            tails.append(encoded)
        else:
            heads.append(encoded)
            tails.append(b"")
            head_size += len(encoded) - 32
    out, offset = b"", head_size
    for head, tail in zip(heads, tails):
        if head is None:
            out += word(offset)
            offset += len(tail)
        else:
            out += head
    return out + b"".join(tails)


def call(signature, *values):
    kinds = split_types(signature[signature.index("(") + 1:-1])
    return selector(signature) + encode_tuple(kinds, list(values))


def sig_constants():
    text = open(SIGS).read()
    out = {}
    for name, body in re.findall(r"^pub const ([A-Z0-9_]+): \[u8; 32\] = \[([^\]]*)\];", text, re.M):
        out[name] = bytes(int(item, 16) for item in body.split(", "))
    for name, body in re.findall(r"^pub const ([A-Z0-9_]+): \[u64; 4\] = \[([^\]]*)\];", text, re.M):
        limbs = [int(item, 16) for item in body.split(", ")]
        out[name] = sum(limb << (64 * index) for index, limb in enumerate(limbs))
    return out


K = sig_constants()


def map_slot(key32, base):
    return int.from_bytes(keccak(key32 + word(base)), "big")


def probe_code(target, opcode):
    return bytes.fromhex("365f5f375f5f365f73") + as_bytes(target) + bytes([0x5a, opcode]) + bytes.fromhex("3d5f5f3e602957 3d5ffd 5b3d5ff3".replace(" ", ""))


class Scenario:
    def __init__(self):
        self.blocks = [[]]

    def tx(self, sender, target, data, value=0, mode=MODE_CALL, note=""):
        self.blocks[-1].append({"from": sender, "to": target, "data": data, "value": value, "mode": mode, "note": note})

    def next_block(self):
        self.blocks.append([])


def token_address(variant, creator, salt, block):
    data = call("getB20Address(uint8,address,bytes32)", variant, creator, salt)
    result = rpc("eth_call", [{"to": FACTORY, "data": "0x" + data.hex()}, block])
    return "0x" + result[-40:]


def build(block, timestamp, permit_signature):
    s = Scenario()
    feature_x = keccak(b"sidewinder.native.vectors.feature")
    policy_feature = K["FEATURE_POLICY_REGISTRY"]

    s.tx(ALICE, ACTIVATION, call("admin()"))
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", policy_feature))
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", feature_x))
    s.tx(ALICE, ACTIVATION, call("checkActivated(bytes32)", policy_feature))
    s.tx(ALICE, ACTIVATION, call("checkActivated(bytes32)", feature_x))
    s.tx(ALICE, ACTIVATION, call("deactivate(bytes32)", K["FEATURE_B20_ASSET"]))
    s.tx(ADMIN, ACTIVATION, call("deactivate(bytes32)", feature_x))
    s.tx(ADMIN, ACTIVATION, call("activate(bytes32)", feature_x))
    s.tx(ADMIN, ACTIVATION, call("activate(bytes32)", feature_x))
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", feature_x))
    s.tx(ADMIN, ACTIVATION, call("deactivate(bytes32)", feature_x))
    s.tx(ADMIN, ACTIVATION, call("setAdmin(address)", ZERO))
    s.tx(ALICE, ACTIVATION, call("setAdmin(address)", ALICE))
    s.tx(ADMIN, ACTIVATION, call("setAdmin(address)", BOB))
    s.tx(ALICE, ACTIVATION, call("admin()"))
    s.tx(ADMIN, ACTIVATION, call("activate(bytes32)", feature_x))
    s.tx(BOB, ACTIVATION, call("setAdmin(address)", ADMIN))
    s.tx(ALICE, ACTIVATION, call("admin()"), value=1)
    s.tx(ALICE, ACTIVATION, b"\xf8\x51")
    s.tx(ALICE, ACTIVATION, b"")
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", feature_x)[:20])
    s.tx(ALICE, ACTIVATION, bytes.fromhex("deadbeef") + word(1))
    s.tx(ALICE, ACTIVATION, call("setAdmin(address)", ALICE)[:4] + b"\x01" + b"\x00" * 31)
    s.tx(ALICE, ACTIVATION, call("activate(bytes32)", feature_x), mode=MODE_STATIC)
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", policy_feature), mode=MODE_STATIC)
    s.tx(ALICE, ACTIVATION, call("isActivated(bytes32)", policy_feature), mode=MODE_DELEGATE)

    allow_id = (1 << 56) | 2
    block_id = 3
    union_id = (2 << 56) | 4
    intersect_id = (3 << 56) | 5
    always_block = (1 << 56) | 1
    inverted = 1 << 63
    s.tx(ALICE, POLICY, call("policyExists(uint64)", 0))
    s.tx(ALICE, POLICY, call("policyExists(uint64)", allow_id))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", 0, ALICE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", always_block, ALICE))
    s.tx(ALICE, POLICY, call("MIN_COMPOSITE_CHILD_POLICIES()"))
    s.tx(ALICE, POLICY, call("MAX_COMPOSITE_CHILD_POLICIES()"))
    s.tx(ALICE, POLICY, call("createPolicy(address,uint8)", ZERO, 1))
    s.tx(ALICE, POLICY, call("createPolicy(address,uint8)", ALICE, 2))
    s.tx(ALICE, POLICY, call("createPolicy(address,uint8)", ALICE, 7))
    s.tx(ALICE, POLICY, call("createPolicy(address,uint8)", ALICE, 1), note="allow_id")
    s.tx(ALICE, POLICY, call("createPolicyWithAccounts(address,uint8,address[])", ALICE, 0, [BOB]), note="block_id")
    s.tx(ALICE, POLICY, call("policyExists(uint64)", allow_id))
    s.tx(ALICE, POLICY, call("policyAdmin(uint64)", allow_id))
    s.tx(ALICE, POLICY, call("updateAllowlist(uint64,bool,address[])", allow_id, True, [ALICE, BOB, CAROL]))
    s.tx(BOB, POLICY, call("updateAllowlist(uint64,bool,address[])", allow_id, True, [DAVE]))
    s.tx(ALICE, POLICY, call("updateBlocklist(uint64,bool,address[])", allow_id, True, [DAVE]))
    s.tx(ALICE, POLICY, call("updateAllowlist(uint64,bool,address[])", allow_id, True, [DAVE] * 65))
    s.tx(ALICE, POLICY, call("updateAllowlist(uint64,bool,address[])", allow_id + 99, True, [DAVE]))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", allow_id, ALICE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", allow_id, DAVE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", block_id, BOB))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", block_id, DAVE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", allow_id | inverted, DAVE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", (allow_id + 50) | inverted, DAVE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", 9 << 56, DAVE))
    s.tx(ALICE, POLICY, call("invertedPolicyId(uint64)", allow_id))
    s.tx(ALICE, POLICY, call("policyExists(uint64)", allow_id | inverted))
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 2, [allow_id]))
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 1, [allow_id, block_id]))
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 2, [allow_id, 0]))
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 2, [allow_id, 77]))
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 2, [allow_id, block_id]), note="union_id")
    s.tx(ALICE, POLICY, call("createCompositePolicy(address,uint8,uint64[])", ALICE, 3, [allow_id, block_id | inverted, block_id]), note="intersect_id")
    s.tx(ALICE, POLICY, call("compositePolicyChildIds(uint64)", union_id))
    s.tx(ALICE, POLICY, call("compositePolicyChildIds(uint64)", intersect_id))
    s.tx(ALICE, POLICY, call("compositePolicyChildIds(uint64)", allow_id))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", union_id, DAVE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", union_id, BOB))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", intersect_id, ALICE))
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", union_id | inverted, BOB))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", union_id, [allow_id, union_id]))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", allow_id, [allow_id, block_id]))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", union_id, [allow_id] * 5))
    s.tx(BOB, POLICY, call("updateComposite(uint64,uint64[])", union_id, [allow_id, block_id]))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", intersect_id, [allow_id, block_id | inverted]))
    s.tx(ALICE, POLICY, call("compositePolicyChildIds(uint64)", intersect_id))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", union_id, [allow_id, block_id, allow_id | inverted, block_id | inverted]))
    s.tx(ALICE, POLICY, call("updateComposite(uint64,uint64[])", union_id, [block_id, allow_id]))
    s.tx(ALICE, POLICY, call("compositePolicyChildIds(uint64)", union_id))
    s.tx(ALICE, POLICY, call("stageUpdateAdmin(uint64,address)", block_id, BOB))
    s.tx(ALICE, POLICY, call("pendingPolicyAdmin(uint64)", block_id))
    s.tx(CAROL, POLICY, call("finalizeUpdateAdmin(uint64)", block_id))
    s.tx(CAROL, POLICY, call("finalizeUpdateAdmin(uint64)", allow_id))
    s.tx(BOB, POLICY, call("finalizeUpdateAdmin(uint64)", block_id))
    s.tx(ALICE, POLICY, call("policyAdmin(uint64)", block_id))
    s.tx(BOB, POLICY, call("stageUpdateAdmin(uint64,address)", block_id, ALICE))
    s.tx(BOB, POLICY, call("stageUpdateAdmin(uint64,address)", block_id, ZERO))
    s.tx(BOB, POLICY, call("updateBlocklist(uint64,bool,address[])", block_id, False, [BOB]))
    s.tx(BOB, POLICY, call("updateBlocklist(uint64,bool,address[])", block_id, True, [BOB, DAVE]))
    s.tx(ALICE, POLICY, call("renounceAdmin(uint64)", block_id))
    s.tx(BOB, POLICY, call("renounceAdmin(uint64)", block_id))
    s.tx(ALICE, POLICY, call("policyAdmin(uint64)", block_id))
    s.tx(ALICE, POLICY, call("policyExists(uint64)", allow_id), value=5)
    s.tx(ALICE, POLICY, bytes.fromhex("12345678"))
    s.tx(ALICE, POLICY, b"\x01")
    s.tx(ALICE, POLICY, call("policyExists(uint64)", allow_id)[:30])
    s.tx(ALICE, POLICY, selector("policyExists(uint64)") + b"\x01" + b"\x00" * 31)
    s.tx(ALICE, POLICY, selector("createPolicyWithAccounts(address,uint8,address[])") + encode_tuple(["address", "uint8", "uint256"], [ALICE, 1, 1 << 200]))
    s.tx(ALICE, POLICY, call("createPolicy(address,uint8)", ALICE, 1), mode=MODE_STATIC)
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", block_id, DAVE), mode=MODE_STATIC)
    s.tx(ALICE, POLICY, call("isAuthorized(uint64,address)", block_id, DAVE), mode=MODE_DELEGATE)

    salt_a = keccak(b"asset-salt")
    salt_s = keccak(b"stable-salt")
    asset = token_address(0, ALICE, salt_a, block)
    stable = token_address(1, BOB, salt_s, block)
    long_uri = "https://example.invalid/metadata/" + "x" * 70
    asset_kinds = "(uint8,string,string,address,uint8)"
    stable_kinds = "(uint8,string,string,address,string)"
    create = "createB20(uint8,bytes32,bytes,bytes[])"

    def asset_params(version=1, name="Sidewinder Test Asset With A Long Name Over 31 Bytes", symbol="SWTA", admin=ALICE, decimals=18):
        return encode_tuple([asset_kinds], [[version, name, symbol, admin, decimals]])

    def stable_params(version=1, name="Sidewinder Dollar", symbol="SWD", admin=BOB, currency="USD"):
        return encode_tuple([stable_kinds], [[version, name, symbol, admin, currency]])

    init_calls = [
        call("grantRole(bytes32,address)", K["MINT_ROLE"], ALICE),
        call("grantRole(bytes32,address)", K["OPERATOR_ROLE"], ALICE),
        call("updateContractURI(string)", long_uri),
        call("mint(address,uint256)", CAROL, 5 * 10**18),
    ]
    s.tx(ALICE, FACTORY, call("getB20Address(uint8,address,bytes32)", 0, ALICE, salt_a))
    s.tx(ALICE, FACTORY, call("getB20Address(uint8,address,bytes32)", 1, BOB, salt_s))
    s.tx(ALICE, FACTORY, call("isB20(address)", asset))
    s.tx(ALICE, FACTORY, call("isB20(address)", ALICE))
    s.tx(ALICE, FACTORY, call("isB20Initialized(address)", asset))
    s.tx(ALICE, FACTORY, call("isB20Initialized(address)", ALICE))
    s.tx(ALICE, asset, call("name()"))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(version=2), []))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(decimals=5), []))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(decimals=19), []))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, stable_params(), []))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params()[:100], []))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), [bytes.fromhex("deadbeef")]))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), [b"\x01\x02"]))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), [call("mint(address,uint256)", ZERO, 1)]))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), [init_calls[0], call("mint(address,uint256)", CAROL, 1 << 200)]))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), [call("transfer(address,uint256)", CAROL, 1)]))
    s.tx(ALICE, FACTORY, selector(create) + encode_tuple(["uint8", "bytes32", "bytes", "bytes[]"], [2, salt_a, asset_params(), []]))
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), init_calls), value=1)
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), init_calls), mode=MODE_STATIC)
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), init_calls), note="asset")
    s.tx(ALICE, FACTORY, call(create, 0, salt_a, asset_params(), init_calls))
    s.tx(ALICE, FACTORY, call("isB20Initialized(address)", asset))
    s.tx(BOB, FACTORY, call(create, 1, salt_s, stable_params(currency=""), []))
    s.tx(BOB, FACTORY, call(create, 1, salt_s, stable_params(currency="usd"), []))
    s.tx(BOB, FACTORY, call(create, 1, salt_s, stable_params(currency="US1"), []))
    s.tx(BOB, FACTORY, call(create, 1, salt_s, stable_params(), []), note="stable")
    s.tx(BOB, FACTORY, call(create, 1, keccak(b"no-admin"), stable_params(admin=ZERO, name="", symbol=""), []))
    s.tx(ALICE, FACTORY, bytes.fromhex("0badf00d"))
    s.tx(ALICE, FACTORY, b"")

    def view_suite(token, who):
        for signature in ["name()", "symbol()", "decimals()", "totalSupply()", "supplyCap()", "contractURI()", "pausedFeatures()", "DOMAIN_SEPARATOR()", "eip712Domain()",
                          "DEFAULT_ADMIN_ROLE()", "MINT_ROLE()", "BURN_ROLE()", "BURN_BLOCKED_ROLE()", "SEIZE_ROLE()", "PAUSE_ROLE()", "UNPAUSE_ROLE()", "METADATA_ROLE()",
                          "TRANSFER_SENDER_POLICY()", "TRANSFER_RECEIVER_POLICY()", "TRANSFER_EXECUTOR_POLICY()", "MINT_RECEIVER_POLICY()", "SEIZE_EXEMPT_POLICY()", "SEIZE_RECEIVER_POLICY()"]:
            s.tx(who, token, call(signature))
        for account in [ALICE, BOB, CAROL]:
            s.tx(who, token, call("balanceOf(address)", account))

    view_suite(asset, ALICE)
    grant = "grantRole(bytes32,address)"
    transfer = "transfer(address,uint256)"
    s.tx(ALICE, asset, call("hasRole(bytes32,address)", K["MINT_ROLE"], ALICE))
    s.tx(ALICE, asset, call("hasRole(bytes32,address)", b"\x00" * 32, ALICE))
    s.tx(ALICE, asset, call("getRoleAdmin(bytes32)", K["MINT_ROLE"]))
    s.tx(BOB, asset, call("mint(address,uint256)", BOB, 1))
    s.tx(ALICE, asset, call("mint(address,uint256)", ALICE, 1000 * 10**18))
    s.tx(ALICE, asset, call("mint(address,uint256)", asset, 1))
    s.tx(ALICE, asset, call("mint(address,uint256)", ZERO, 1))
    s.tx(ALICE, asset, call("mintWithMemo(address,uint256,bytes32)", BOB, 7, keccak(b"memo-1")))
    s.tx(ALICE, asset, call(transfer, BOB, 100 * 10**18))
    s.tx(ALICE, asset, call(transfer, asset, 1))
    s.tx(ALICE, asset, call(transfer, ZERO, 1))
    s.tx(ALICE, asset, call(transfer, BOB, 1 << 255))
    s.tx(ALICE, asset, call(transfer, ALICE, 3))
    s.tx(ALICE, asset, call(transfer, BOB, 0))
    s.tx(ALICE, asset, call("transferWithMemo(address,uint256,bytes32)", DAVE, 11, keccak(b"memo-2")))
    s.tx(ALICE, asset, call("approve(address,uint256)", BOB, 60))
    s.tx(ALICE, asset, call("approve(address,uint256)", ZERO, 60))
    s.tx(ALICE, asset, call("allowance(address,address)", ALICE, BOB))
    s.tx(BOB, asset, call("transferFrom(address,address,uint256)", ALICE, CAROL, 61))
    s.tx(BOB, asset, call("transferFrom(address,address,uint256)", ALICE, CAROL, 25))
    s.tx(BOB, asset, call("transferFromWithMemo(address,address,uint256,bytes32)", ALICE, CAROL, 35, keccak(b"memo-3")))
    s.tx(ALICE, asset, call("allowance(address,address)", ALICE, BOB))
    s.tx(ALICE, asset, call("approve(address,uint256)", CAROL, (1 << 256) - 1))
    s.tx(CAROL, asset, call("transferFrom(address,address,uint256)", ALICE, DAVE, 9))
    s.tx(CAROL, asset, call("transferFrom(address,address,uint256)", ZERO, DAVE, 0))
    s.tx(ALICE, asset, call("burn(uint256)", 1))
    for role in ["BURN_ROLE", "BURN_BLOCKED_ROLE", "SEIZE_ROLE", "PAUSE_ROLE", "UNPAUSE_ROLE", "METADATA_ROLE"]:
        s.tx(ALICE, asset, call(grant, K[role], ALICE))
    s.tx(ALICE, asset, call(grant, K["BURN_ROLE"], ALICE))
    s.tx(BOB, asset, call(grant, K["BURN_ROLE"], BOB))
    s.tx(ALICE, asset, call("burn(uint256)", 10))
    s.tx(ALICE, asset, call("burn(uint256)", 1 << 250))
    s.tx(ALICE, asset, call("burnWithMemo(uint256,bytes32)", 2, keccak(b"memo-4")))
    s.tx(ALICE, asset, call("burnBlocked(address,uint256)", BOB, 5))
    for scope in ["TRANSFER_SENDER_POLICY", "TRANSFER_RECEIVER_POLICY", "TRANSFER_EXECUTOR_POLICY", "MINT_RECEIVER_POLICY", "SEIZE_EXEMPT_POLICY", "SEIZE_RECEIVER_POLICY"]:
        s.tx(ALICE, asset, call("policyId(bytes32)", K[scope]))
    s.tx(ALICE, asset, call("policyId(bytes32)", keccak(b"unknown-scope")))
    s.tx(BOB, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_SENDER_POLICY"], block_id))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_SENDER_POLICY"], 12345))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", keccak(b"unknown-scope"), block_id))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_SENDER_POLICY"], block_id))
    s.tx(ALICE, asset, call("policyId(bytes32)", K["TRANSFER_SENDER_POLICY"]))
    s.tx(BOB, asset, call(transfer, CAROL, 1))
    s.tx(ALICE, asset, call(transfer, CAROL, 1))
    s.tx(ALICE, asset, call("burnBlocked(address,uint256)", BOB, 5))
    s.tx(ALICE, asset, call("burnBlocked(address,uint256)", CAROL, 5))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_RECEIVER_POLICY"], allow_id))
    s.tx(ALICE, asset, call(transfer, DAVE, 1))
    s.tx(ALICE, asset, call(transfer, CAROL, 1))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_EXECUTOR_POLICY"], block_id))
    s.tx(CAROL, asset, call("transferFrom(address,address,uint256)", ALICE, CAROL, 2))
    s.tx(ALICE, asset, call("approve(address,uint256)", DAVE, 100))
    s.tx(DAVE, asset, call("transferFrom(address,address,uint256)", ALICE, CAROL, 2))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_EXECUTOR_POLICY"], union_id))
    s.tx(CAROL, asset, call("transferFrom(address,address,uint256)", ALICE, CAROL, 2))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["TRANSFER_EXECUTOR_POLICY"], 0))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["MINT_RECEIVER_POLICY"], allow_id | inverted))
    s.tx(ALICE, asset, call("mint(address,uint256)", CAROL, 1))
    s.tx(ALICE, asset, call("mint(address,uint256)", DAVE, 1))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["MINT_RECEIVER_POLICY"], 0))
    seize = "seizeWithMemo(address,address,uint256,bytes32)"
    memo = keccak(b"memo-5")
    s.tx(BOB, asset, call(seize, BOB, CAROL, 1, memo))
    s.tx(ALICE, asset, call(seize, BOB, BOB, 1, memo))
    s.tx(ALICE, asset, call(seize, BOB, asset, 1, memo))
    s.tx(ALICE, asset, call(seize, ZERO, CAROL, 1, memo))
    s.tx(ALICE, asset, call(seize, BOB, CAROL, 1, memo))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["SEIZE_EXEMPT_POLICY"], always_block))
    s.tx(ALICE, asset, call(seize, BOB, CAROL, 3, memo))
    s.tx(ALICE, asset, call("updatePolicy(bytes32,uint64)", K["SEIZE_RECEIVER_POLICY"], always_block))
    s.tx(ALICE, asset, call(seize, BOB, CAROL, 3, memo))
    s.tx(ALICE, asset, call("pause(uint8[])", []))
    s.tx(BOB, asset, call("pause(uint8[])", [0]))
    s.tx(ALICE, asset, selector("pause(uint8[])") + encode_tuple(["uint256[]"], [[4]]))
    s.tx(ALICE, asset, call("pause(uint8[])", [0, 3]))
    s.tx(ALICE, asset, call("pausedFeatures()"))
    s.tx(ALICE, asset, call("isPaused(uint8)", 0))
    s.tx(ALICE, asset, call("isPaused(uint8)", 1))
    s.tx(ALICE, asset, call(transfer, CAROL, 1))
    s.tx(ALICE, asset, call(seize, BOB, CAROL, 3, memo))
    s.tx(ALICE, asset, call("mint(address,uint256)", CAROL, 1))
    s.tx(ALICE, asset, call("unpause(uint8[])", [0, 1, 3]))
    s.tx(ALICE, asset, call("pausedFeatures()"))
    s.tx(BOB, asset, call("updateSupplyCap(uint256)", 10))
    s.tx(ALICE, asset, call("updateSupplyCap(uint256)", 10))
    s.tx(ALICE, asset, call("updateSupplyCap(uint256)", 1 << 128))
    s.tx(ALICE, asset, call("updateSupplyCap(uint256)", 2000 * 10**18))
    s.tx(ALICE, asset, call("mint(address,uint256)", CAROL, 1500 * 10**18))
    s.tx(ALICE, asset, call("supplyCap()"))
    s.tx(BOB, asset, call("updateName(string)", "nope"))
    s.tx(ALICE, asset, call("updateName(string)", "Short"))
    s.tx(ALICE, asset, call("name()"))
    s.tx(ALICE, asset, call("updateName(string)", "A name that is exactly long enough to need three storage chunks, at least sixty-five bytes"))
    s.tx(ALICE, asset, call("updateName(string)", "Thirty-three byte long name here!"))
    s.tx(ALICE, asset, call("name()"))
    s.tx(ALICE, asset, call("updateSymbol(string)", "SWT2"))
    s.tx(ALICE, asset, call("updateContractURI(string)", ""))
    s.tx(ALICE, asset, call("contractURI()"))
    s.tx(ALICE, asset, selector("updateName(string)") + word(32) + word(2) + b"\xff\xfe" + b"\x00" * 30)
    s.tx(ALICE, asset, call("DOMAIN_SEPARATOR()"), note="domain")
    s.tx(ALICE, asset, call("eip712Domain()"))
    signer = permit_signature["signer"]
    deadline = timestamp + 10**7
    permit = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"
    s.tx(ALICE, asset, call("nonces(address)", signer))
    s.tx(ALICE, asset, call(permit, signer, BOB, 777, 1, 27, word(1), word(1)))
    s.tx(ALICE, asset, call(permit, signer, BOB, 777, deadline, 29, word(1), word(1)))
    s.tx(ALICE, asset, call(permit, signer, BOB, 777, deadline, 27, word(0), word(1)))
    s.tx(ALICE, asset, call(permit, signer, BOB, 778, deadline, permit_signature["v"], permit_signature["r"], permit_signature["s"]))
    s.tx(ALICE, asset, call(permit, signer, BOB, 777, deadline, permit_signature["v"], permit_signature["r"], permit_signature["s"]), note="permit")
    s.tx(ALICE, asset, call(permit, signer, BOB, 777, deadline, permit_signature["v"], permit_signature["r"], permit_signature["s"]))
    s.tx(ALICE, asset, call("nonces(address)", signer))
    s.tx(ALICE, asset, call("allowance(address,address)", signer, BOB))

    s.tx(ALICE, asset, call("OPERATOR_ROLE()"))
    s.tx(ALICE, asset, call("WAD_PRECISION()"))
    s.tx(ALICE, asset, call("MAX_UI_MULTIPLIER()"))
    for signature in ["multiplier()", "uiMultiplier()", "newUIMultiplier()", "effectiveAt()", "totalSupplyUI()"]:
        s.tx(ALICE, asset, call(signature))
    s.tx(BOB, asset, call("updateMultiplier(uint256)", 2 * 10**18))
    s.tx(ALICE, asset, call("updateMultiplier(uint256)", 0))
    s.tx(ALICE, asset, call("updateMultiplier(uint256)", 1 << 128))
    s.tx(ALICE, asset, call("updateMultiplier(uint256)", 2 * 10**18))
    s.tx(ALICE, asset, call("toScaledBalance(uint256)", 12345))
    s.tx(ALICE, asset, call("toScaledBalance(uint256)", 1 << 250))
    s.tx(ALICE, asset, call("toRawBalance(uint256)", 12345))
    s.tx(ALICE, asset, call("toUIAmount(uint256)", 999))
    s.tx(ALICE, asset, call("fromUIAmount(uint256)", 999))
    s.tx(ALICE, asset, call("scaledBalanceOf(address)", CAROL))
    s.tx(ALICE, asset, call("balanceOfUI(address)", CAROL))
    s.tx(ALICE, asset, call("totalSupplyUI()"))
    update_ui = "updateUIMultiplier(uint256,uint256)"
    s.tx(ALICE, asset, call("cancelUIMultiplierUpdate()"))
    s.tx(ALICE, asset, call(update_ui, 3 * 10**18, 1))
    s.tx(ALICE, asset, call(update_ui, 3 * 10**18, 1 << 70))
    s.tx(ALICE, asset, call(update_ui, 0, timestamp + 50000))
    s.tx(BOB, asset, call(update_ui, 3 * 10**18, timestamp + 50000))
    s.tx(ALICE, asset, call(update_ui, 3 * 10**18, timestamp + 50000))
    s.tx(ALICE, asset, call(update_ui, 4 * 10**18, timestamp + 60000))
    for signature in ["multiplier()", "uiMultiplier()", "newUIMultiplier()", "effectiveAt()"]:
        s.tx(ALICE, asset, call(signature))
    s.tx(ALICE, asset, call("cancelUIMultiplierUpdate()"))
    s.tx(ALICE, asset, call("effectiveAt()"))
    s.tx(ALICE, asset, call(update_ui, 5 * 10**18, timestamp + 50000))
    s.tx(ALICE, asset, call("updateMultiplier(uint256)", 6 * 10**18))
    s.tx(ALICE, asset, call(update_ui, 7 * 10**18, timestamp + 50000))
    for interface in ["01ffc9a7", "a60bf13d", "4bd27648", "d890fd71", "57854fc3", "ffffffff"]:
        s.tx(ALICE, asset, call("supportsInterface(bytes4)", bytes.fromhex(interface)))
    batch = "batchMint(address[],uint256[])"
    s.tx(ALICE, asset, call(batch, [BOB, CAROL], [1]))
    s.tx(ALICE, asset, call(batch, [], []))
    s.tx(BOB, asset, call(batch, [BOB], [1]))
    s.tx(ALICE, asset, call(batch, [BOB, CAROL, ZERO], [1, 2, 3]))
    s.tx(ALICE, asset, call(batch, [BOB, CAROL, DAVE], [1, 2, 3]))
    meta = "updateExtraMetadata(string,string)"
    s.tx(ALICE, asset, call(meta, "", "v"))
    s.tx(BOB, asset, call(meta, "k", "v"))
    s.tx(ALICE, asset, call(meta, "isin", "US0000000000"))
    s.tx(ALICE, asset, call(meta, "a key that is itself longer than thirty-one bytes", "y" * 100))
    s.tx(ALICE, asset, call("extraMetadata(string)", "isin"))
    s.tx(ALICE, asset, call("extraMetadata(string)", "a key that is itself longer than thirty-one bytes"))
    s.tx(ALICE, asset, call("extraMetadata(string)", "missing"))
    s.tx(ALICE, asset, call(meta, "a key that is itself longer than thirty-one bytes", "z" * 40))
    s.tx(ALICE, asset, call(meta, "a key that is itself longer than thirty-one bytes", ""))
    s.tx(ALICE, asset, call(meta, "isin", ""))
    s.tx(ALICE, asset, call("extraMetadata(string)", "isin"))
    announce = "announce(bytes[],string,string,string)"
    s.tx(ALICE, asset, call("isAnnouncementIdUsed(string)", "split-1"))
    s.tx(BOB, asset, call(announce, [], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [b"\x01"], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [call(announce, [], "inner", "d", "u")], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [call(transfer, ZERO, 1)], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [bytes.fromhex("deadbeef")], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [call("updateMultiplier(uint256)", 8 * 10**18), call("mint(address,uint256)", BOB, 4), call("name()")], "split-1", "A two-for-one forward split of the test asset", "https://example.invalid/split"))
    s.tx(ALICE, asset, call(announce, [], "split-1", "d", "u"))
    s.tx(ALICE, asset, call(announce, [], "", "", ""))
    s.tx(ALICE, asset, call("isAnnouncementIdUsed(string)", "split-1"))
    s.tx(ALICE, asset, selector(announce) + word(1 << 100))

    role_admin = "setRoleAdmin(bytes32,bytes32)"
    s.tx(BOB, asset, call(role_admin, K["MINT_ROLE"], K["PAUSE_ROLE"]))
    s.tx(ALICE, asset, call(role_admin, K["MINT_ROLE"], K["PAUSE_ROLE"]))
    s.tx(ALICE, asset, call("getRoleAdmin(bytes32)", K["MINT_ROLE"]))
    s.tx(ALICE, asset, call(grant, K["MINT_ROLE"], BOB))
    s.tx(ALICE, asset, call("revokeRole(bytes32,address)", K["MINT_ROLE"], BOB))
    s.tx(ALICE, asset, call("revokeRole(bytes32,address)", K["MINT_ROLE"], DAVE))
    s.tx(BOB, asset, call("revokeRole(bytes32,address)", K["BURN_ROLE"], ALICE))
    s.tx(ALICE, asset, call("revokeRole(bytes32,address)", b"\x00" * 32, ALICE))
    s.tx(ALICE, asset, call("renounceRole(bytes32,address)", K["BURN_ROLE"], BOB))
    s.tx(ALICE, asset, call("renounceRole(bytes32,address)", K["BURN_ROLE"], ALICE))
    s.tx(ALICE, asset, call("renounceRole(bytes32,address)", b"\x00" * 32, ALICE))
    s.tx(BOB, asset, call("renounceLastAdmin()"))
    s.tx(ALICE, asset, call(grant, b"\x00" * 32, BOB))
    s.tx(ALICE, asset, call("renounceLastAdmin()"))
    s.tx(ALICE, asset, call("renounceRole(bytes32,address)", b"\x00" * 32, ALICE))
    s.tx(BOB, asset, call("renounceLastAdmin()"))
    s.tx(BOB, asset, call(grant, K["MINT_ROLE"], BOB))
    s.tx(ALICE, asset, call("hasRole(bytes32,address)", b"\x00" * 32, BOB))
    s.tx(ALICE, asset, call("name()"), value=1)
    s.tx(ALICE, asset, bytes.fromhex("0badf00d"))
    s.tx(ALICE, asset, b"\x06")
    s.tx(ALICE, asset, call("currency()"))
    s.tx(ALICE, asset, call("balanceOf(address)", ALICE)[:24])
    s.tx(ALICE, asset, selector("balanceOf(address)") + b"\x01" + b"\x00" * 31)
    s.tx(ALICE, asset, call(transfer, CAROL, 1), mode=MODE_STATIC)
    s.tx(ALICE, asset, call("balanceOf(address)", CAROL), mode=MODE_STATIC)
    s.tx(ALICE, asset, call("balanceOf(address)", CAROL), mode=MODE_DELEGATE)

    view_suite(stable, BOB)
    s.tx(BOB, stable, call("currency()"))
    s.tx(BOB, stable, call("multiplier()"))
    s.tx(BOB, stable, call(grant, K["MINT_ROLE"], BOB))
    s.tx(BOB, stable, call("mint(address,uint256)", BOB, 10**12))
    s.tx(BOB, stable, call(transfer, ALICE, 10**6))
    s.tx(BOB, stable, call(transfer, stable, 10**6))
    s.tx(BOB, stable, call("approve(address,uint256)", ALICE, 500))
    s.tx(ALICE, stable, call("transferFrom(address,address,uint256)", BOB, CAROL, 400))
    s.tx(BOB, stable, call("updatePolicy(bytes32,uint64)", K["TRANSFER_SENDER_POLICY"], block_id))
    s.tx(BOB, stable, call(transfer, ALICE, 1))
    s.tx(BOB, stable, call("totalSupply()"))
    s.tx(BOB, stable, call("balanceOf(address)", CAROL))

    s.tx(ALICE, NONCE, call("getNonce(address,uint256)", ALICE, 1))
    s.tx(ALICE, NONCE, call("getNonce(address,uint256)", ALICE, 0))
    s.tx(ALICE, NONCE, call("getNonce(address,uint256)", ALICE, 1), value=1)
    s.tx(ALICE, NONCE, bytes.fromhex("aabbccdd"))
    s.tx(ALICE, NONCE, call("getNonce(address,uint256)", ALICE, 1)[:40])
    s.tx(ALICE, NONCE, call("getNonce(address,uint256)", ALICE, 1), mode=MODE_DELEGATE)
    for signature in ["getTransactionSender()", "getTransactionPayer()", "getTransactionSenderActorId()"]:
        s.tx(CAROL, TXCTX, call(signature))
        s.tx(CAROL, TXCTX, call(signature), mode=MODE_STATIC)
    s.tx(CAROL, TXCTX, call("getTransactionSender()"), value=1)
    s.tx(CAROL, TXCTX, bytes.fromhex("aabbccdd"))
    s.tx(CAROL, TXCTX, b"")

    s.next_block()
    for signature in ["multiplier()", "uiMultiplier()", "newUIMultiplier()", "effectiveAt()", "totalSupplyUI()"]:
        s.tx(ALICE, asset, call(signature))
    s.tx(ALICE, asset, call("balanceOfUI(address)", CAROL))
    s.tx(ALICE, asset, call("cancelUIMultiplierUpdate()"))
    s.tx(ALICE, asset, call(update_ui, 9 * 10**18, timestamp + 300000))
    s.tx(ALICE, asset, call("multiplier()"))
    s.tx(ALICE, asset, call("newUIMultiplier()"))
    s.tx(ALICE, asset, call("updateMultiplier(uint256)", 10**18))
    s.tx(ALICE, asset, call("multiplier()"))
    s.tx(ALICE, asset, call(update_ui, 2 * 10**18, timestamp + 150000))
    s.tx(ALICE, asset, call(permit, signer, BOB, 1, timestamp + 10, 27, word(1), word(1)))
    return s, asset, stable


def prestate():
    root = K["ACTIVATION_ROOT"]
    slots = {}
    for name in ["FEATURE_POLICY_REGISTRY", "FEATURE_B20_STABLECOIN", "FEATURE_B20_ASSET"]:
        slots[map_slot(K[name], root)] = 1
    slots[root + 1] = int(ADMIN, 16)
    return [
        (ACTIVATION, b"\xef", slots),
        (POLICY, b"", {}),
        (STATIC_PROBE, None, {}),
        (DELEGATE_PROBE, None, {}),
    ]


def simulate(scenario, block, timestamp):
    overrides = {}
    for address, code, slots in prestate():
        if code is None:
            continue
        overrides[address] = {"code": "0x" + code.hex(), "state": {"0x%064x" % key: "0x%064x" % value for key, value in slots.items()}}
    for account in [ADMIN, ALICE, BOB, CAROL, DAVE]:
        overrides[account] = {"balance": hex(10**21)}
    block_calls = []
    for index, txs in enumerate(scenario.blocks):
        calls = []
        local = dict(overrides) if index == 0 else {}
        for position, tx in enumerate(txs):
            target = tx["to"]
            if tx["mode"] != MODE_CALL:
                probe = "0x%040x" % (int(STATIC_PROBE if tx["mode"] == MODE_STATIC else DELEGATE_PROBE, 16) + (index << 32) + position)
                local[probe] = {"code": "0x" + probe_code(target, 0xfa if tx["mode"] == MODE_STATIC else 0xf4).hex()}
                tx["probe"] = probe
                target = probe
            calls.append({"from": tx["from"], "to": target, "input": "0x" + tx["data"].hex(), "value": hex(tx["value"]), "gas": hex(TX_GAS)})
        entry = {"stateOverrides": local, "calls": calls}
        if index > 0:
            entry["blockOverrides"] = {"time": hex(timestamp + 100000 * index)}
        block_calls.append(entry)
    return rpc("eth_simulateV1", [{"blockStateCalls": block_calls, "validation": False, "traceTransfers": False}, block])


def rust_bytes(data):
    return "&[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def main():
    block = PINNED_BLOCK or rpc("eth_blockNumber", [])
    header = rpc("eth_getBlockByNumber", [block, False])
    timestamp = int(header["timestamp"], 16)
    chain_id = int(rpc("eth_chainId", []), 16)
    signer = cast("wallet", "address", "--private-key", SIGNER_KEY).lower()
    placeholder = {"signer": signer, "v": 27, "r": word(1), "s": word(1)}
    scenario, asset, stable = build(block, timestamp, placeholder)
    first = simulate(scenario, block, timestamp)
    flat = [tx for txs in scenario.blocks for tx in txs]
    results = [item for entry in first for item in entry["calls"]]
    domain = None
    for tx, result in zip(flat, results):
        if tx["note"] == "domain":
            domain = bytes.fromhex(result["returnData"][2:])
    if domain is None or len(domain) != 32:
        raise SystemExit("no domain separator from node")
    deadline = timestamp + 10**7
    struct_hash = keccak(K["TYPEHASH"] + encode_tuple(["address", "address", "uint256", "uint256", "uint256"], [signer, BOB, 777, 0, deadline]))
    digest = keccak(b"\x19\x01" + domain + struct_hash)
    signature = bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", SIGNER_KEY, "0x" + digest.hex())[2:])
    signed = {"signer": signer, "v": signature[64], "r": signature[:32], "s": signature[32:64]}
    scenario, asset, stable = build(block, timestamp, signed)
    answer = simulate(scenario, block, timestamp)
    expected_ids = {"allow_id": (1 << 56) | 2, "block_id": 3, "union_id": (2 << 56) | 4, "intersect_id": (3 << 56) | 5}
    lines = []
    lines.append("pub struct LogVector {")
    lines.append("    pub address: [u8; 20],")
    lines.append("    pub topics: &'static [&'static str],")
    lines.append("    pub data: &'static str,")
    lines.append("}")
    lines.append("")
    lines.append("pub struct TxVector {")
    lines.append("    pub block: usize,")
    lines.append("    pub mode: u8,")
    lines.append("    pub from: [u8; 20],")
    lines.append("    pub to: [u8; 20],")
    lines.append("    pub probe: [u8; 20],")
    lines.append("    pub value: u64,")
    lines.append("    pub input: &'static str,")
    lines.append("    pub success: bool,")
    lines.append("    pub gas_used: u64,")
    lines.append("    pub output: &'static str,")
    lines.append("    pub logs: &'static [LogVector],")
    lines.append("}")
    lines.append("")
    lines.append("pub struct AccountVector {")
    lines.append("    pub address: [u8; 20],")
    lines.append("    pub code: &'static [u8],")
    lines.append("    pub storage: &'static [([u8; 32], [u8; 32])],")
    lines.append("}")
    lines.append("")
    lines.append("pub const SOURCE_BLOCK: u64 = %d;" % int(block, 16))
    lines.append("pub const CHAIN_ID: u64 = %d;" % chain_id)
    lines.append("pub const TX_GAS_LIMIT: u64 = %d;" % TX_GAS)
    lines.append("pub const ASSET_TOKEN: [u8; 20] = %s;" % rust_bytes(as_bytes(asset))[1:])
    lines.append("pub const STABLECOIN_TOKEN: [u8; 20] = %s;" % rust_bytes(as_bytes(stable))[1:])
    envs = []
    for entry in answer:
        envs.append("(%d, %d, %s)" % (int(entry["number"], 16), int(entry["timestamp"], 16), rust_bytes(as_bytes(entry["miner"]))[1:]))
    lines.append("pub const BLOCKS: [(u64, u64, [u8; 20]); %d] = [%s];" % (len(envs), ", ".join(envs)))
    accounts = []
    for address, code, slots in prestate():
        if code is None:
            continue
        storage = ", ".join("(%s, %s)" % (rust_bytes(word(key))[1:], rust_bytes(word(value))[1:]) for key, value in sorted(slots.items()))
        accounts.append("    AccountVector { address: %s, code: %s, storage: &[%s] }," % (rust_bytes(as_bytes(address))[1:], rust_bytes(code), storage))
    lines.append("pub const PRESTATE: [AccountVector; %d] = [" % len(accounts))
    lines.extend(accounts)
    lines.append("];")
    rows = []
    counts = {"ok": 0, "revert": 0}
    for index, entry in enumerate(answer):
        for tx, result in zip(scenario.blocks[index], entry["calls"]):
            success = result["status"] == "0x1"
            counts["ok" if success else "revert"] += 1
            output = bytes.fromhex(result["returnData"][2:])
            if not success:
                output = bytes.fromhex(result.get("error", {}).get("data", "0x")[2:])
            if tx["note"] in expected_ids:
                if not success or int.from_bytes(output, "big") != expected_ids[tx["note"]]:
                    raise SystemExit("node disagrees with assumed policy id for %s: %s" % (tx["note"], result))
            if tx["note"] in ("asset", "stable", "permit") and not success:
                raise SystemExit("scenario step %s failed on node: %s" % (tx["note"], result))
            logs = []
            for log in result.get("logs", []):
                topics = ", ".join('"%s"' % topic[2:] for topic in log["topics"])
                logs.append("LogVector { address: %s, topics: &[%s], data: %s }" % (rust_bytes(as_bytes(log["address"]))[1:], topics, '"%s"' % log["data"][2:]))
            rows.append("    TxVector { block: %d, mode: %d, from: %s, to: %s, probe: %s, value: %d, input: %s, success: %s, gas_used: %d, output: %s, logs: &[%s] }," % (
                index, tx["mode"], rust_bytes(as_bytes(tx["from"]))[1:], rust_bytes(as_bytes(tx["to"]))[1:], rust_bytes(as_bytes(tx.get("probe", ZERO)))[1:], tx["value"],
                '"%s"' % tx["data"].hex(), "true" if success else "false", int(result["gasUsed"], 16), '"%s"' % output.hex(), ", ".join(logs)))
    lines.append("pub const TXS: [TxVector; %d] = [" % len(rows))
    lines.extend(rows)
    lines.append("];")
    with open(OUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    sys.stderr.write("block %d: %d txs (%d ok, %d reverted) -> %s\n" % (int(block, 16), len(rows), counts["ok"], counts["revert"], OUT))


main()
