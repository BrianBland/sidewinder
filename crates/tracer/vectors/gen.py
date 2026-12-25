"""Writes src/vectors.rs: small contracts of our own and what go-ethereum's tracers say about calls to them.

  python3 -I crates/tracer/vectors/gen.py GETH DIRECTORY
"""
import importlib.util
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
spec = importlib.util.spec_from_file_location("traces_geth", os.path.join(root, "tools", "traces", "geth.py"))
geth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(geth)

OPS = {name: code for code, name in {
    0x00: "STOP", 0x01: "ADD", 0x08: "ADDMOD", 0x20: "KECCAK256", 0x30: "ADDRESS", 0x31: "BALANCE", 0x33: "CALLER", 0x35: "CALLDATALOAD", 0x37: "CALLDATACOPY",
    0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY", 0x3F: "EXTCODEHASH", 0x44: "PREVRANDAO", 0x47: "SELFBALANCE", 0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD",
    0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5A: "GAS", 0x5B: "JUMPDEST", 0x5C: "TLOAD", 0x5D: "TSTORE", 0x5E: "MCOPY", 0x5F: "PUSH0", 0x80: "DUP1", 0x81: "DUP2", 0x90: "SWAP1",
    0xA0: "LOG0", 0xA1: "LOG1", 0xA2: "LOG2", 0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE", 0xF3: "RETURN", 0xF4: "DELEGATECALL", 0xF5: "CREATE2", 0xFA: "STATICCALL", 0xFD: "REVERT", 0xFE: "INVALID", 0xFF: "SELFDESTRUCT",
}.items()}

SENDER = "0x" + "a1" * 20
COINBASE = "0x" + "c0" * 20
A, B, C, D, E = ("0x" + pair * 20 for pair in ("1a", "2b", "3c", "4d", "5e"))


def code(*parts):
    out = bytearray()
    for part in parts:
        if isinstance(part, bytes):
            out += part
        elif isinstance(part, str) and part.startswith("0x"):
            raw = bytes.fromhex(part[2:])
            out += bytes([0x5F + len(raw)]) + raw
        elif isinstance(part, str):
            out.append(OPS[part])
        else:
            raw = part.to_bytes(max(1, (part.bit_length() + 7) // 8), "big")
            out += bytes([0x5F + len(raw)]) + raw
    return bytes(out)


def call(kind, to, gas=50000, value=0, given=(0, 0), taken=(0, 0)):
    words = [taken[1], taken[0], given[1], given[0]] + ([value] if kind in ("CALL", "CALLCODE") else []) + [to, gas, kind]
    return code(*words)


def store(text):
    out = b""
    padded = text + bytes(-len(text) % 32)
    for at in range(0, len(padded), 32):
        out += code("0x" + padded[at : at + 32].hex(), at, "MSTORE")
    return out


def reason(text):
    raw = bytes.fromhex("08c379a0") + (32).to_bytes(32, "big") + len(text).to_bytes(32, "big") + text + bytes(-len(text) % 32)
    return store(raw) + code(len(raw), 0, "REVERT")


def deploy(runtime):
    return store(runtime) + code(len(runtime), 0, "RETURN")


def create(init, value=0, salt=None):
    tail = code(len(init), 0, value, "CREATE") if salt is None else code(salt, len(init), 0, value, "CREATE2")
    return store(init) + tail


def account(balance=0, nonce=1, text=b"", **slots):
    return {"balance": hex(balance), "nonce": hex(nonce), "code": "0x" + text.hex(), "storage": {hex(int(name[1:])): hex(value) for name, value in slots.items()}}


SETTER = code(5, 1, "SSTORE", 0, 2, "SSTORE", 7, 3, "SSTORE", 0, 3, "SSTORE", 4, "SLOAD", "POP", 9, 1, "TSTORE", 1, "TLOAD", "POP", "STOP")
PANIC = store(bytes.fromhex("4e487b71") + (0x11).to_bytes(32, "big")) + code(36, 0, "REVERT")
LOGGER = code("0x" + "77" * 32, 0, "MSTORE", 9, 8, 32, 0, "LOG2")
HASHER = call("STATICCALL", 2, given=(0, 40), taken=(0, 32))



def cast(*words):
    return subprocess.run(["cast", *words], check=True, capture_output=True, text=True).stdout.strip()


KEY, OTHER_KEY = "0x" + "%064x" % 7, "0x" + "%064x" % 9
AUTHORITY = cast("wallet", "address", KEY).lower()


def delegation(target):
    """The authorization as cast signs it, and the same as an argument of a call."""
    signed = cast("wallet", "sign-auth", target, "--private-key", KEY, "--nonce", "0", "--chain", "1")
    chain, address, nonce, parity, r, s = json.loads(cast("from-rlp", signed))
    whole = lambda text: "0x" + (text[2:].lstrip("0") or "0")
    return signed, {"chainId": whole(chain), "address": address, "nonce": whole(nonce), "yParity": whole(parity), "r": whole(r), "s": whole(s)}


CASES = {
    "a plain transfer": ({}, {"to": A, "value": 5}),
    "an empty call with data": ({}, {"to": A, "input": "0x11223344"}),
    "nested calls of every kind": (
        {
            A: account(100, 1, LOGGER + call("CALL", B, value=3, given=(0, 36), taken=(0, 8)) + call("STATICCALL", C, given=(0, 4)) + call("DELEGATECALL", D, given=(0, 40)) + call("CALLCODE", E, value=1) + code("RETURNDATASIZE", 0, "MSTORE", 32, 0, "RETURN")),
            B: account(0, 1, LOGGER + call("CALL", C, value=2) + call("STATICCALL", 4, given=(0, 40), taken=(0, 40)) + code(32, 0, "RETURN")),
            C: account(0, 1, HASHER + code(32, 0, "RETURN")),
            D: account(0, 1, LOGGER + call("CALL", E, value=1) + code("STOP"), s1=1),
            E: account(7, 0, code("CALLER", "BALANCE", "SELFBALANCE", "ADDRESS", "EXTCODEHASH", "STOP")),
        },
        {"to": A, "value": 9, "input": "0xaabbccdd" + "00" * 32},
    ),
    "a revert with a reason inside": (
        {A: account(0, 1, LOGGER + call("CALL", B, value=0) + code("RETURNDATASIZE", 0, 0, "RETURNDATACOPY", "RETURNDATASIZE", 0, "RETURN")), B: account(0, 1, LOGGER + call("CALL", C) + reason(b"not \"today\", caf\xc3\xa9")), C: account(0, 1, LOGGER + SETTER, s2=8)},
        {"to": A},
    ),
    "a panic at the top": ({A: account(0, 1, SETTER[:-1] + PANIC, s2=8, s4=6)}, {"to": A}),
    "a revert without a reason": ({A: account(0, 1, code(3, 0, "REVERT"))}, {"to": A, "value": 1}),
    "storage and refunds": ({A: account(0, 1, SETTER, s2=8, s4=6), B: account()}, {"to": A, "list": [[B, [1]], [A, [2, 9]]]}),
    "every fault of a frame": (
        {
            A: account(1, 1, call("CALL", B) + call("CALL", C) + call("CALL", D) + call("CALL", E) + call("CALL", B, given=(0, 1)) + call("STATICCALL", "0x" + "6f" * 20) + call("CALL", C, value=5) + call("CALL", "0x" + "7a" * 20, gas=30) + call("CALL", 6, gas=10, given=(0, 128)) + code("STOP")),
            B: account(0, 1, code("ADD")),
            C: account(0, 1, code(3, "JUMP")),
            D: account(0, 1, code("INVALID")),
            E: account(0, 1, code(1, 0, 0, "RETURNDATACOPY")),
            "0x" + "6f" * 20: account(0, 1, code(1, 1, "SSTORE")),
            "0x" + "7a" * 20: account(0, 1, code("JUMPDEST", 0, "JUMP")),
        },
        {"to": A, "gas": 900000},
    ),
    "an undefined operation at the top": ({A: account(0, 1, code(1, bytes([0x0C])))}, {"to": A, "gas": 40000}),
    "out of gas in the middle of a block": ({A: account(0, 1, code(1, 2, "ADD", "POP", 1, 1, "SSTORE", 3, "POP"))}, {"to": A, "gas": 21020}),
    "memory that costs too much": ({A: account(0, 1, code(1, 1 << 40, "MSTORE"))}, {"to": A}),
    "contracts that create contracts": (
        {A: account(50, 3, create(deploy(code(1, 2, "ADD", "STOP")), 4) + create(deploy(b"\x00\x01"), 0, 0x99) + create(deploy(b"\x00\x01"), 0, 0x99) + create(code(1, 1, "SSTORE") + reason(b"no")) + create(deploy(b"\xef\x00")) + create(code("INVALID")) + create(b"\x00", 1 << 70) + code("STOP"))},
        {"to": A, "gas": 900000},
    ),
    "a transaction that creates": ({B: account(0, 1, SETTER)}, {"input": "0x" + (code(1, 0, "SSTORE") + call("CALL", B) + deploy(code(9, "POP"))).hex(), "value": 3}),
    "a creation that fails": ({}, {"input": "0x" + (code(1, 0, "SSTORE") + reason(b"never")).hex(), "value": 3}),
    "contracts that end themselves": (
        {
            A: account(5, 1, call("CALL", B) + call("DELEGATECALL", C) + create(code(E, "SELFDESTRUCT"), 2) + code("STOP")),
            B: account(9, 1, LOGGER + code(E, "SELFDESTRUCT"), s1=4),
            C: account(0, 1, code(D, "SELFDESTRUCT")),
        },
        {"to": A, "value": 1, "gas": 400000},
    ),
    "a delegated account": (
        {A: account(5, 1, bytes.fromhex("ef0100") + bytes.fromhex(B[2:])), B: account(0, 1, LOGGER + call("CALL", C) + code(1, 1, "SSTORE")), C: account(0, 2, bytes.fromhex("ef0100") + bytes.fromhex(D[2:])), D: account(0, 1, code("ADDRESS", "BALANCE", "STOP"))},
        {"to": A, "fork": "Prague"},
    ),
    "a call of itself until the gas is gone": ({A: account(0, 1, call("CALL", A, gas=1 << 40) + code("STOP"))}, {"to": A, "gas": 36000}),
    "a precompile that is called itself": ({}, {"to": "0x" + "00" * 19 + "04", "input": "0x0102"}),
    "the sender calls itself": ({}, {"to": SENDER, "value": 2}),
    "a tip for the block's author": ({A: account(0, 1, SETTER, s2=8)}, {"to": A, "price": 19}),
    "before selfdestruct changed": ({A: account(5, 1, call("CALL", B) + code("STOP")), B: account(9, 1, code(E, "SELFDESTRUCT"), s1=4)}, {"to": A, "fork": "Shanghai"}),
    "creations without code": ({A: account(5, 1, code(0, 0, 2, "CREATE", "EXTCODEHASH") + code(7, 0, 0, 0, "CREATE2", "BALANCE", "STOP"))}, {"to": A}),
    "an operation of a later fork": ({A: account(0, 1, call("CALL", B) + code(1, bytes([0xF9]))), B: account(0, 1, code(9, bytes([0x1E])))}, {"to": A, "fork": "Prague"}),
    "calls that cannot be paid": (
        {
            A: account(5, 1, call("CALL", B, gas=2300) + call("CALL", C, gas=3000) + call("CALL", D, gas=5000) + call("CALL", E, gas=15000) + code("STOP")),
            B: account(0, 1, call("STATICCALL", "0x" + "70" * 20)),
            C: account(0, 1, call("STATICCALL", "0x" + "71" * 20, taken=(0, 10000))),
            D: account(0, 1, call("CALL", "0x" + "72" * 20, value=1)),
            E: account(5, 1, call("CALL", "0x" + "73" * 20, value=1)),
        },
        {"to": A, "fork": "Shanghai"},
    ),
    "a creation in Amsterdam that cannot pay for its account": ({A: account(50, 3, call("CALL", B, gas=30000) + code("STOP")), B: account(0, 1, code(0, 0, 0, "CREATE"))}, {"to": A, "fork": "Amsterdam"}),
    "precompiles that cannot be paid": ({A: account(0, 1, call("CALL", 10, gas=1000, given=(0, 192)) + call("CALL", 8, gas=1000, given=(0, 100)) + call("CALL", 15, gas=1000, given=(0, 384)) + call("CALL", 15, gas=1000, given=(0, 100)) + code(255, 28, "MSTORE8") + call("CALL", 5, gas=1000, given=(0, 96)) + code("STOP"))}, {"to": A}),
    "a transaction that delegates an account and gets gas back": ({AUTHORITY: account(5, 0, s1=5), B: account(0, 1, code(0, 1, "SSTORE", "ADDRESS", "BALANCE", "STOP"))}, {"to": AUTHORITY, "input": "0x11223344", "delegate": B}),
    "stores at the edge of a stipend": ({A: account(0, 1, call("CALL", B, gas=2306) + call("CALL", B, gas=2307) + code("STOP")), B: account(0, 1, code(1, 1, "SSTORE"), s1=1)}, {"to": A}),
    "four steps of 299 bytes": ({A: account(0, 1, code(0, 0, 0, 0, 0, 0, "STOP"))}, {"to": A, "gas": 121003}),
    "logs before, between and after calls": ({A: account(0, 1, LOGGER + call("CALL", B) + LOGGER + call("CALL", C) + call("CALL", B) + LOGGER + code("STOP")), B: account(0, 1, call("CALL", D) + LOGGER)}, {"to": A}),
    "a creation that looks at itself": ({}, {"input": "0x" + code("ADDRESS", "BALANCE", "STOP").hex(), "value": 3}),
    "a transaction that creates without code": ({}, {"value": 1}),
    "creations in Amsterdam": ({A: account(50, 3, create(deploy(code(1, 2, "ADD", "STOP")), 4) + create(b"\x00", 1 << 70) + code(0, 0, 0, "CREATE") + SETTER, s2=8)}, {"to": A, "gas": 900000, "fork": "Amsterdam"}),
}


def rust(text):
    return json.dumps(text, ensure_ascii=False)


def main():
    binary, work = sys.argv[1:3]
    nodes, lines = {}, []
    block = {"number": "0x10", "time": "0x3e8", "gasLimit": "0x1c9c380", "feeRecipient": COINBASE, "prevRandao": "0x" + "5a" * 32, "baseFeePerGas": "0x7", "blobBaseFee": "0x1"}
    lines.append("pub struct Case {\n    pub name: &'static str,\n    pub fork: &'static str,\n    pub accounts: &'static str,\n    pub to: &'static str,\n    pub gas: u64,\n    pub gas_price: u64,\n    pub value: u64,\n    pub input: &'static str,\n    pub list: &'static str,\n    pub raw: &'static str,\n    pub answers: [&'static str; 7],\n}\n")
    lines.append(f'pub const SENDER: &str = "{SENDER}";\npub const COINBASE: &str = "{COINBASE}";\n')
    lines.append("pub const OPTIONS: &[&str] = &[\n" + "".join(f"    {rust(json.dumps(options))},\n" for options in geth.OPTIONS) + "];\n")
    try:
        for place, (name, (accounts, sent)) in enumerate(CASES.items()):
            fork = sent.get("fork", "Osaka")
            if fork not in nodes:
                nodes[fork] = geth.Node(binary, work, fork)
            whole = {SENDER: account(10**20, 6), **accounts}
            gas, price = sent.get("gas", 300000), sent.get("price", 7)
            asked = {"from": SENDER, "gas": hex(gas), "gasPrice": hex(price), "value": hex(sent.get("value", 0)), "input": sent.get("input", "0x")}
            if "to" in sent:
                asked["to"] = sent["to"]
            listed = sent.get("list", [])
            if listed:
                asked["accessList"] = [{"address": address, "storageKeys": ["0x" + key.to_bytes(32, "big").hex() for key in keys]} for address, keys in listed]
            raw = "0x"
            if "delegate" in sent:
                signed, item = delegation(sent["delegate"])
                asked["authorizationList"] = [item]
                raw = cast("mktx", sent["to"], asked["input"], "--auth", signed, "--private-key", OTHER_KEY, "--nonce", "6", "--gas-limit", str(gas), "--gas-price", str(price), "--priority-gas-price", "0", "--chain", "1")
            _, overrides = geth.request_of({"transaction": {"sender": SENDER, "gasLimit": ["0x0"], "value": ["0x0"], "data": ["0x"], "nonce": "0x0"}, "env": {"currentNumber": "0x0", "currentTimestamp": "0x0", "currentGasLimit": "0x0", "currentCoinbase": COINBASE, "currentBaseFee": "0x0"}, "pre": whole}, "Paris", {"indexes": {"gas": 0, "value": 0, "data": 0}})
            overrides["blockOverrides"] = block
            answers = nodes[fork].ask([{"jsonrpc": "2.0", "id": at, "method": "debug_traceCall", "params": [asked, "0x0", {**options, **overrides}]} for at, options in enumerate(geth.OPTIONS)])
            texts = []
            for answer in sorted(answers, key=lambda answer: answer["id"]):
                if "error" in answer:
                    raise SystemExit(f"{name}: {answer['error']}")
                texts.append(json.dumps(geth.bare(answer["result"]), separators=(",", ":"), ensure_ascii=False))
            lines.append(f"fn case_{place}() -> Case {{\n    Case {{\n        name: {rust(name)},\n        fork: {rust(fork)},")
            held = "\n".join(" ".join([address, one["balance"], one["nonce"], one["code"], *(f"{slot}={value}" for slot, value in one["storage"].items())]) for address, one in whole.items())
            keys = "\n".join(" ".join([address, *map(hex, keys)]) for address, keys in listed)
            lines.append(f'        accounts: {rust(held)},\n        to: "{sent.get("to", "")}",\n        gas: {gas},\n        gas_price: {price},\n        value: {sent.get("value", 0)},\n        input: "{sent.get("input", "0x")}",\n        list: {rust(keys)},\n        raw: "{raw}",\n        answers: [')
            lines += [f"            {rust(text)}," for text in texts]
            lines.append("        ],\n    }\n}\n")
    finally:
        for node in nodes.values():
            node.stop()
    lines.append("pub fn cases() -> Vec<Case> {\n    let mut all = Vec::new();\n" + "".join(f"    all.push(case_{place}());\n" for place in range(len(CASES))) + "    all\n}")
    with open(os.path.join(os.path.dirname(here), "src", "vectors.rs"), "w") as out:
        out.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
