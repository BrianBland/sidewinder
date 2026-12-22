import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

RPC = os.environ.get("SW_BASE_RPC") or sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
ANVIL = os.path.expanduser("~/.foundry/bin/anvil")
ANVIL_PORT = 18999
ANVIL_RPC = "http://127.0.0.1:%d" % ANVIL_PORT
FORK_GAS = 100_000_000_000
PINNED_BLOCK = 71990672
TX_GAS = 10_000_000
CALL_GAS_PRICE = 9
BASE_FEE = 7
BLOCK_GAS_LIMIT = 30_000_000
COINBASE = "cb" * 20
PREVRANDAO = "dd" * 32
MODE_CALL = 0
MODE_SIM = 1
STATUS_SUCCESS = 0
STATUS_REVERT = 1
STATUS_HALT = 2
HALT_MARKERS = [
    "out of gas",
    "outofgas",
    "invalid opcode",
    "opcode",
    "stack",
    "jump",
    "invalidfeopcode",
    "notactivated",
    "statechangeduringstaticcall",
    "state change",
    "write protection",
    "out of bounds",
    "outofoffset",
    "create",
    "nonce",
    "precompile",
    "halt",
]

OPCODES = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "DIV": 0x04, "SDIV": 0x05, "MOD": 0x06, "SMOD": 0x07,
    "ADDMOD": 0x08, "MULMOD": 0x09, "EXP": 0x0A, "SIGNEXTEND": 0x0B, "LT": 0x10, "GT": 0x11, "SLT": 0x12,
    "SGT": 0x13, "EQ": 0x14, "ISZERO": 0x15, "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19, "BYTE": 0x1A,
    "SHL": 0x1B, "SHR": 0x1C, "SAR": 0x1D, "CLZ": 0x1E, "KECCAK256": 0x20, "ADDRESS": 0x30, "BALANCE": 0x31,
    "ORIGIN": 0x32, "CALLER": 0x33, "CALLVALUE": 0x34, "CALLDATALOAD": 0x35, "CALLDATASIZE": 0x36,
    "CALLDATACOPY": 0x37, "CODESIZE": 0x38, "CODECOPY": 0x39, "GASPRICE": 0x3A, "EXTCODESIZE": 0x3B,
    "EXTCODECOPY": 0x3C, "RETURNDATASIZE": 0x3D, "RETURNDATACOPY": 0x3E, "EXTCODEHASH": 0x3F, "BLOCKHASH": 0x40,
    "COINBASE": 0x41, "TIMESTAMP": 0x42, "NUMBER": 0x43, "PREVRANDAO": 0x44, "GASLIMIT": 0x45, "CHAINID": 0x46,
    "SELFBALANCE": 0x47, "BASEFEE": 0x48, "BLOBHASH": 0x49, "BLOBBASEFEE": 0x4A, "POP": 0x50, "MLOAD": 0x51,
    "MSTORE": 0x52, "MSTORE8": 0x53, "SLOAD": 0x54, "SSTORE": 0x55, "JUMP": 0x56, "JUMPI": 0x57, "PC": 0x58,
    "MSIZE": 0x59, "GAS": 0x5A, "JUMPDEST": 0x5B, "TLOAD": 0x5C, "TSTORE": 0x5D, "MCOPY": 0x5E, "PUSH0": 0x5F,
    "CREATE": 0xF0, "CALL": 0xF1, "CALLCODE": 0xF2, "RETURN": 0xF3, "DELEGATECALL": 0xF4, "CREATE2": 0xF5,
    "STATICCALL": 0xFA, "REVERT": 0xFD, "INVALID": 0xFE, "SELFDESTRUCT": 0xFF,
}
for _n in range(1, 33):
    OPCODES["PUSH%d" % _n] = 0x5F + _n
for _n in range(1, 17):
    OPCODES["DUP%d" % _n] = 0x7F + _n
    OPCODES["SWAP%d" % _n] = 0x8F + _n
for _n in range(5):
    OPCODES["LOG%d" % _n] = 0xA0 + _n

MAX = (1 << 256) - 1
NEG = lambda value: (1 << 256) - value


def rpc(method, params, url=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url or RPC, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.loads(response.read())


def addr(label):
    return hashlib.sha256(("sidewinder-evm-vectors:" + label).encode()).digest()[:20].hex()


def parse_int(token):
    return int(token, 16) if token.startswith("0x") else int(token)


def asm(text):
    tokens = text.split()
    items = []
    position = 0
    labels = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token.endswith(":"):
            labels[token[:-1]] = position
            continue
        if token.startswith("@"):
            items.append(("label", token[1:]))
            position += 3
            continue
        if token == "PUSH":
            value = parse_int(tokens[index])
            index += 1
            if value == 0:
                items.append(("raw", bytes([0x5F])))
                position += 1
            else:
                size = (value.bit_length() + 7) // 8
                items.append(("raw", bytes([0x5F + size]) + value.to_bytes(size, "big")))
                position += 1 + size
            continue
        if token == "ADDR":
            label = tokens[index]
            index += 1
            items.append(("raw", bytes([0x73]) + bytes.fromhex(addr(label))))
            position += 21
            continue
        if token == "RAW":
            data = bytes.fromhex(tokens[index][2:])
            index += 1
            items.append(("raw", data))
            position += len(data)
            continue
        if token.startswith("PUSH") and token != "PUSH0":
            size = int(token[4:])
            value = parse_int(tokens[index])
            index += 1
            items.append(("raw", bytes([0x5F + size]) + value.to_bytes(size, "big")))
            position += 1 + size
            continue
        items.append(("raw", bytes([OPCODES[token]])))
        position += 1
    out = b""
    for kind, payload in items:
        if kind == "raw":
            out += payload
        else:
            out += bytes([0x61]) + labels[payload].to_bytes(2, "big")
    return out


RET_TOP = " PUSH0 MSTORE PUSH 32 PUSH0 RETURN"
RET_MEM = lambda size: " PUSH %d PUSH0 RETURN" % size


def harness(target_label, inner_gas):
    return asm(
        "CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY GAS "
        "PUSH0 PUSH0 CALLDATASIZE PUSH0 CALLVALUE ADDR %s PUSH4 %d CALL "
        "GAS DUP3 SUB PUSH 32 MSTORE PUSH0 MSTORE "
        "RETURNDATASIZE PUSH0 PUSH 64 RETURNDATACOPY RETURNDATASIZE PUSH 64 ADD PUSH0 RETURN" % (target_label, inner_gas)
    )


def initcode_for(runtime):
    size = len(runtime)
    prefix_len = 13
    prefix = asm("PUSH2 %d PUSH2 %d PUSH0 CODECOPY PUSH2 %d PUSH0 RETURN" % (size, prefix_len, size))
    assert len(prefix) == prefix_len
    return prefix + runtime


def store_bytes(data, offset=0):
    text = ""
    position = 0
    while position < len(data):
        chunk = data[position:position + 32]
        word = int.from_bytes(chunk.ljust(32, b"\x00"), "big")
        text += " PUSH32 %d PUSH %d MSTORE" % (word, offset + position)
        position += 32
    return text


CASES = []


def account(code=b"", balance=0, nonce=0, storage=None):
    return {"code": code, "balance": balance, "nonce": nonce, "storage": storage or {}}


def call(to, data=b"", value=0, gas=TX_GAS, access_list=None):
    return {"to": to, "data": data, "value": value, "gas": gas, "access_list": access_list or []}


def access_list_json(item):
    return [{"address": "0x" + resolve(label), "storageKeys": ["0x%064x" % slot for slot in slots]}
            for label, slots in item["access_list"]]


def add_case(name, mode, accounts, calls):
    full = {"caller": account(balance=10**19)}
    full.update(accounts)
    CASES.append({"name": name, "mode": mode, "accounts": full, "calls": calls})


def wrapped(name, program, inner_gas=1_000_000, data=b"", value=0, extra=None, mode=MODE_CALL, storage=None,
            balance=0, both=False, access_list=None):
    code = program if isinstance(program, bytes) else asm(program)
    accounts = {
        "harness": account(code=harness("target", inner_gas), nonce=1),
        "target": account(code=code, nonce=1, storage=storage, balance=balance),
    }
    if extra:
        accounts.update(extra)
    modes = [MODE_CALL, MODE_SIM] if both else [mode]
    for selected in modes:
        suffix = "_sim" if (both and selected == MODE_SIM) else ""
        add_case(name + suffix, selected, accounts,
                 [call("harness", data=data, value=value, access_list=access_list)])


def binary(name, op, first, second):
    wrapped("%s_%s" % (op.lower(), name), "PUSH %d PUSH %d %s" % (second, first, op) + RET_TOP)


def unary(name, op, value):
    wrapped("%s_%s" % (op.lower(), name), "PUSH %d %s" % (value, op) + RET_TOP)


def ternary(name, op, first, second, third):
    wrapped("%s_%s" % (op.lower(), name), "PUSH %d PUSH %d PUSH %d %s" % (third, second, first, op) + RET_TOP)


def define_arithmetic():
    binary("order", "SUB", 5, 3)
    binary("wrap", "SUB", 3, 5)
    binary("wrap", "ADD", MAX, 2)
    binary("wrap", "MUL", MAX, MAX)
    binary("order", "DIV", 7, 2)
    binary("zero", "DIV", 7, 0)
    binary("negative", "SDIV", NEG(7), 2)
    binary("overflow", "SDIV", 1 << 255, MAX)
    binary("zero", "SDIV", NEG(7), 0)
    binary("order", "MOD", 7, 3)
    binary("zero", "MOD", 7, 0)
    binary("negative", "SMOD", NEG(7), 3)
    binary("negative_divisor", "SMOD", 7, NEG(3))
    ternary("wide", "ADDMOD", MAX, 2, 7)
    ternary("zero", "ADDMOD", MAX, 2, 0)
    ternary("wide", "MULMOD", MAX, MAX, 13)
    ternary("zero", "MULMOD", MAX, MAX, 0)
    binary("zero_exponent", "EXP", 2, 0)
    binary("one_byte", "EXP", 3, 5)
    binary("two_bytes", "EXP", 3, 0x0101)
    binary("full_exponent", "EXP", 3, MAX)
    binary("zero_base", "EXP", 0, 0)
    binary("byte0_negative", "SIGNEXTEND", 0, 0xFF)
    binary("byte0_positive", "SIGNEXTEND", 0, 0x17F)
    binary("byte1", "SIGNEXTEND", 1, 0x8000)
    binary("byte30", "SIGNEXTEND", 30, 1 << 247)
    binary("byte31", "SIGNEXTEND", 31, 1 << 255)
    binary("huge_index", "SIGNEXTEND", MAX, 0xFF)
    binary("order", "LT", 1, 2)
    binary("reverse", "LT", 2, 1)
    binary("order", "GT", 2, 1)
    binary("reverse", "GT", 1, 2)
    binary("negative", "SLT", MAX, 1)
    binary("reverse", "SLT", 1, MAX)
    binary("negative", "SGT", 1, MAX)
    binary("reverse", "SGT", MAX, 1)
    binary("same", "EQ", 9, 9)
    binary("differ", "EQ", 9, 1 << 200)
    unary("zero", "ISZERO", 0)
    unary("high", "ISZERO", 1 << 255)
    binary("mix", "AND", 0xF0F0, 0xFF00)
    binary("mix", "OR", 0xF0F0, 0xFF00)
    binary("mix", "XOR", 0xF0F0, 0xFF00)
    unary("mix", "NOT", 0xF0F0)
    word = int.from_bytes(bytes(range(1, 33)), "big")
    binary("first", "BYTE", 0, word)
    binary("last", "BYTE", 31, word)
    binary("middle", "BYTE", 17, word)
    binary("out", "BYTE", 32, word)
    binary("huge", "BYTE", MAX, word)
    binary("one", "SHL", 1, word)
    binary("limb", "SHL", 64, word)
    binary("edge", "SHL", 255, 1)
    binary("out", "SHL", 256, word)
    binary("one", "SHR", 1, word)
    binary("limb", "SHR", 192, word)
    binary("out", "SHR", 256, word)
    binary("negative", "SAR", 1, NEG(8))
    binary("negative_all", "SAR", 255, 1 << 255)
    binary("negative_out", "SAR", 256, 1 << 255)
    binary("positive_out", "SAR", 300, (1 << 255) - 1)
    unary("zero", "CLZ", 0)
    unary("one", "CLZ", 1)
    unary("max", "CLZ", MAX)
    unary("limb", "CLZ", 1 << 64)
    wrapped("keccak_empty", "PUSH0 PUSH0 KECCAK256" + RET_TOP)
    wrapped("keccak_word", "PUSH 0xdeadbeef PUSH0 MSTORE PUSH 32 PUSH0 KECCAK256" + RET_TOP)
    wrapped("keccak_expand", "PUSH 0xdeadbeef PUSH0 MSTORE PUSH 33 PUSH 100 KECCAK256" + RET_TOP)
    wrapped("keccak_rate", "PUSH 1 PUSH 135 MSTORE8 PUSH 137 PUSH0 KECCAK256" + RET_TOP)


def define_environment():
    payload = bytes(range(1, 41))
    wrapped("env_address_caller_value", "ADDRESS PUSH0 MSTORE CALLER PUSH 32 MSTORE CALLVALUE PUSH 64 MSTORE "
            "ORIGIN PUSH 96 MSTORE SELFBALANCE PUSH 128 MSTORE" + RET_MEM(160), value=12345, balance=7)
    wrapped("env_block", "NUMBER PUSH0 MSTORE TIMESTAMP PUSH 32 MSTORE COINBASE PUSH 64 MSTORE GASLIMIT PUSH 96 MSTORE "
            "PREVRANDAO PUSH 128 MSTORE BASEFEE PUSH 160 MSTORE BLOBBASEFEE PUSH 192 MSTORE CHAINID PUSH 224 MSTORE "
            "GASPRICE PUSH 256 MSTORE PUSH0 BLOBHASH PUSH 288 MSTORE PUSH 5 BLOBHASH PUSH 320 MSTORE" + RET_MEM(352),
            both=True)
    wrapped("calldataload_start", "PUSH0 CALLDATALOAD" + RET_TOP, data=payload)
    wrapped("calldataload_partial", "PUSH 20 CALLDATALOAD" + RET_TOP, data=payload)
    wrapped("calldataload_edge", "PUSH 40 CALLDATALOAD" + RET_TOP, data=payload)
    wrapped("calldataload_far", "PUSH32 %d CALLDATALOAD" % MAX + RET_TOP, data=payload)
    wrapped("calldatasize", "CALLDATASIZE" + RET_TOP, data=payload)
    wrapped("calldatacopy_overrun", "PUSH 48 PUSH 8 PUSH 3 CALLDATACOPY MSIZE PUSH 96 MSTORE" + RET_MEM(128),
            data=payload)
    wrapped("calldatacopy_far_source", "PUSH 1 PUSH0 MSTORE8 PUSH 32 PUSH32 %d PUSH0 CALLDATACOPY" % MAX + RET_MEM(32),
            data=payload)
    wrapped("calldatacopy_zero_len_far_dest", "PUSH0 PUSH0 PUSH32 %d CALLDATACOPY MSIZE" % MAX + RET_TOP, data=payload)
    wrapped("calldatacopy_out_of_gas", "PUSH 1 PUSH0 PUSH5 0x0100000000 CALLDATACOPY", data=payload)
    wrapped("codesize", "CODESIZE" + RET_TOP)
    wrapped("codecopy_overrun", "PUSH 64 PUSH 2 PUSH0 CODECOPY" + RET_MEM(64))
    wrapped("codecopy_far_source", "PUSH 1 PUSH0 MSTORE8 PUSH 32 PUSH9 0x010000000000000000 PUSH0 CODECOPY" + RET_MEM(32))
    wrapped("returndatasize_initial", "RETURNDATASIZE" + RET_TOP)
    wrapped("pc_gas_msize", "PC PUSH0 MSTORE PC PUSH 32 MSTORE GAS PUSH 64 MSTORE MSIZE PUSH 96 MSTORE" + RET_MEM(128))


def define_blockhash(latest):
    offsets = [0, 1, 255, 256, 257, -1, -2]
    for offset in offsets:
        number = latest + 1 - offset
        name = "blockhash_back_%d" % offset if offset >= 0 else "blockhash_ahead_%d" % (-offset)
        wrapped(name, "PUSH %d BLOCKHASH" % number + RET_TOP)
    wrapped("blockhash_huge", "PUSH32 %d BLOCKHASH" % MAX + RET_TOP)


def define_memory():
    wrapped("mstore_mload", "PUSH 0x1122 PUSH 5 MSTORE PUSH 5 MLOAD PUSH0 MLOAD PUSH 64 MSTORE PUSH 96 MSTORE MSIZE "
            "PUSH 128 MSTORE" + RET_MEM(160))
    wrapped("mstore8_low_byte", "PUSH 0x1234 PUSH 31 MSTORE8 PUSH 0xff PUSH0 MSTORE8" + RET_MEM(32))
    wrapped("mload_expand_one_past", "PUSH 1 MLOAD MSIZE" + RET_TOP)
    wrapped("memory_expand_4k", "PUSH 1 PUSH 0x1000 MSTORE MSIZE" + RET_TOP)
    wrapped("memory_expand_64k", "PUSH 1 PUSH 0x10000 MSTORE MSIZE" + RET_TOP)
    wrapped("memory_expand_1m", "PUSH 1 PUSH 0x100000 MSTORE8 MSIZE" + RET_TOP, inner_gas=5_000_000)
    wrapped("memory_expand_out_of_gas", "PUSH 1 PUSH 0x100000 MSTORE8 MSIZE" + RET_TOP, inner_gas=100_000)
    wrapped("memory_offset_overflow", "PUSH 1 PUSH32 %d MSTORE" % MAX)
    wrapped("memory_offset_u64_edge", "PUSH 1 PUSH8 0xffffffffffffffe0 MSTORE")
    wrapped("mcopy_forward_overlap", "PUSH32 %d PUSH0 MSTORE PUSH 32 PUSH0 PUSH 8 MCOPY" %
            int.from_bytes(bytes(range(1, 33)), "big") + RET_MEM(64))
    wrapped("mcopy_backward_overlap", "PUSH32 %d PUSH 16 MSTORE PUSH 32 PUSH 16 PUSH 4 MCOPY" %
            int.from_bytes(bytes(range(1, 33)), "big") + RET_MEM(64))
    wrapped("mcopy_expand_by_source", "PUSH 1 PUSH0 MSTORE PUSH 32 PUSH 200 PUSH0 MCOPY MSIZE PUSH 32 MSTORE" + RET_MEM(64))
    wrapped("mcopy_zero_len_far", "PUSH0 PUSH32 %d PUSH32 %d MCOPY MSIZE" % (MAX, MAX) + RET_TOP)
    wrapped("mcopy_far_dest_out_of_gas", "PUSH 1 PUSH0 PUSH32 %d MCOPY" % MAX)
    wrapped("return_zero_len_far_offset", "PUSH0 PUSH32 %d RETURN" % MAX)
    wrapped("revert_zero_len_far_offset", "PUSH0 PUSH32 %d REVERT" % MAX)
    wrapped("return_expands_memory", "PUSH 100 PUSH 1000 RETURN")


def define_flow():
    wrapped("push_sizes", "PUSH1 0x01 PUSH2 0x0203 PUSH16 0x0405060708090a0b0c0d0e0f10111213 "
            "PUSH32 %d PUSH0 MSTORE PUSH 32 MSTORE PUSH 64 MSTORE PUSH 96 MSTORE" % (MAX - 5) + RET_MEM(128))
    wrapped("push31_push17", "PUSH31 %d PUSH17 %d PUSH0 MSTORE PUSH 32 MSTORE" % ((1 << 248) - 3, (1 << 136) - 9)
            + RET_MEM(64))
    pushes = " ".join("PUSH %d" % value for value in range(1, 18))
    wrapped("dup1_dup16", pushes + " DUP1 PUSH0 MSTORE DUP16 PUSH 32 MSTORE DUP8 PUSH 64 MSTORE" + RET_MEM(96))
    wrapped("swap1_swap16", pushes + " SWAP1 SWAP16 SWAP7 PUSH0 MSTORE PUSH 32 MSTORE SWAP3 PUSH 64 MSTORE "
            "PUSH 96 MSTORE" + RET_MEM(128))
    wrapped("pop", "PUSH 1 PUSH 2 POP" + RET_TOP)
    wrapped("jump_valid", "@dest JUMP INVALID dest: JUMPDEST PUSH 7" + RET_TOP)
    wrapped("jumpi_taken", "PUSH 1 @dest JUMPI PUSH 5" + RET_TOP + " dest: JUMPDEST PUSH 7" + RET_TOP)
    wrapped("jumpi_not_taken", "PUSH0 @dest JUMPI PUSH 5" + RET_TOP + " dest: JUMPDEST PUSH 7" + RET_TOP)
    wrapped("jumpi_not_taken_bad_dest", "PUSH0 PUSH 0xffff JUMPI PUSH 5" + RET_TOP)
    wrapped("jumpi_high_condition", "PUSH32 %d @dest JUMPI PUSH 5" % (1 << 255) + RET_TOP + " dest: JUMPDEST PUSH 7"
            + RET_TOP)
    wrapped("jump_into_push_data", "PUSH 4 JUMP PUSH1 0x5b PUSH 7" + RET_TOP)
    wrapped("jump_not_jumpdest", "PUSH 3 JUMP STOP PUSH 7" + RET_TOP)
    wrapped("jump_past_end", "PUSH 0x1000 JUMP JUMPDEST")
    wrapped("jump_huge", "PUSH32 %d JUMP JUMPDEST" % ((1 << 64) + 35))
    wrapped("jump_to_code_len", "PUSH 4 JUMP JUMPDEST")
    wrapped("jumpdest_after_push32_data", "@dest JUMP PUSH32 %d dest: JUMPDEST PUSH 9" % int("5b" * 32, 16) + RET_TOP)
    wrapped("stack_underflow", "PUSH 1 ADD")
    wrapped("stack_underflow_dup", "PUSH 1 DUP2")
    wrapped("stack_underflow_swap", "PUSH 1 SWAP1")
    wrapped("stack_overflow", "loop: JUMPDEST PUSH0 @loop JUMP", inner_gas=1_000_000)
    wrapped("stack_exactly_full", "loop: JUMPDEST PC DUP1 MSIZE PUSH 32 ADD MSTORE MSIZE PUSH2 %d GT @loop JUMPI MSIZE"
            % (32 * 1023 + 32) + RET_TOP, inner_gas=3_000_000)
    wrapped("invalid_fe", "INVALID")
    for byte in [0x0C, 0x1F, 0x21, 0x4B, 0xA5, 0xB0, 0xE0, 0xEF, 0xF6, 0xF8, 0xFB, 0xFC]:
        wrapped("undefined_%02x" % byte, bytes([byte]))
    wrapped("implicit_stop", "PUSH 1 PUSH 2 ADD")
    wrapped("truncated_push", bytes([0x60, 0x01, 0x7F, 0xFF]))
    wrapped("exact_gas", "PUSH 1 PUSH 2 ADD POP", inner_gas=11)
    wrapped("one_short_gas", "PUSH 1 PUSH 2 ADD POP", inner_gas=10)
    wrapped("zero_gas_stop", "STOP", inner_gas=0)
    wrapped("zero_gas_push", "PUSH0", inner_gas=1)
    wrapped("revert_with_data", "PUSH 0xabcdef PUSH0 MSTORE PUSH 3 PUSH 29 REVERT")
    wrapped("return_with_data", "PUSH 0xabcdef PUSH0 MSTORE PUSH 3 PUSH 29 RETURN")


def define_storage():
    for original in [0, 1]:
        for current in [0, 1, 2]:
            for new in [0, 1, 2]:
                program = "PUSH %d PUSH0 SSTORE PUSH %d PUSH0 SSTORE PUSH0 SLOAD" % (current, new) + RET_TOP
                wrapped("sstore_%d_%d_%d" % (original, current, new), program, storage={0: original}, both=True)
        for new in [0, 1, 2]:
            program = "PUSH %d PUSH0 SSTORE" % new
            wrapped("sstore_direct_%d_%d" % (original, new), program, storage={0: original}, both=True)
    wrapped("sstore_restore_after_clear", "PUSH0 PUSH0 SSTORE PUSH 5 PUSH0 SSTORE PUSH0 PUSH0 SSTORE PUSH 1 PUSH0 SSTORE",
            storage={0: 1}, both=True)
    wrapped("sstore_many_clears_refund_cap", " ".join("PUSH0 PUSH %d SSTORE" % slot for slot in range(8)),
            storage={slot: 9 for slot in range(8)}, both=True)
    wrapped("sload_cold_then_warm", "PUSH 3 SLOAD PUSH 3 SLOAD ADD PUSH 4 SLOAD ADD" + RET_TOP, storage={3: 10, 4: 20})
    peeker = asm("PUSH 5 SLOAD POP ADDR funded BALANCE POP CALLDATASIZE @fail JUMPI STOP fail: JUMPDEST PUSH0 PUSH0 REVERT")
    wrapped("warmth_reverts_with_frame",
            "PUSH0 PUSH0 PUSH 1 PUSH0 PUSH0 ADDR peeker GAS CALL POP GAS PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 ADDR peeker GAS "
            "CALL POP GAS SWAP1 SUB PUSH0 MSTORE GAS PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 ADDR peeker GAS CALL POP GAS SWAP1 SUB "
            "PUSH 32 MSTORE" + RET_MEM(64),
            extra={"peeker": account(code=peeker, nonce=1, storage={5: 1}), "funded": account(balance=5)})
    listed = "PUSH 3 SLOAD PUSH 4 SLOAD ADD ADDR funded BALANCE ADD ADDR nobody EXTCODESIZE ADD" + RET_TOP
    wrapped("access_list_warms_slots_and_addresses", listed, storage={3: 10, 4: 20},
            extra={"funded": account(balance=5)}, both=True,
            access_list=[("target", [3]), ("funded", []), ("nobody", [1, 2])])
    wrapped("access_list_absent_baseline", listed, storage={3: 10, 4: 20}, extra={"funded": account(balance=5)},
            both=True)
    wrapped("sload_missing", "PUSH32 %d SLOAD" % MAX + RET_TOP, storage={3: 10})
    wrapped("sstore_sentry_fails", "PUSH 1 PUSH0 SSTORE PUSH 1 PUSH0 SSTORE", inner_gas=5 + 22100 + 5 + 2300)
    wrapped("sstore_sentry_passes", "PUSH 1 PUSH0 SSTORE PUSH 1 PUSH0 SSTORE", inner_gas=5 + 22100 + 5 + 2301)
    wrapped("sstore_out_of_gas_exact", "PUSH 1 PUSH0 SSTORE", inner_gas=5 + 22100)
    wrapped("sstore_out_of_gas_short", "PUSH 1 PUSH0 SSTORE", inner_gas=5 + 22099)
    wrapped("tstore_tload", "PUSH 7 PUSH 1 TSTORE PUSH 1 TLOAD PUSH 2 TLOAD PUSH 32 MSTORE PUSH0 MSTORE PUSH 1 SLOAD "
            "PUSH 64 MSTORE" + RET_MEM(96))
    keeper = asm("PUSH0 CALLDATALOAD PUSH 1 EQ @write JUMPI PUSH0 CALLDATALOAD PUSH 2 EQ @fail JUMPI PUSH 1 TLOAD"
                 + RET_TOP + " write: JUMPDEST PUSH 0x55 PUSH 1 TSTORE STOP fail: JUMPDEST PUSH 0x66 PUSH 1 TSTORE "
                 "PUSH0 PUSH0 REVERT")
    wrapped("transient_persists_across_calls_and_reverts",
            "PUSH 1 PUSH0 MSTORE PUSH0 PUSH0 PUSH 32 PUSH0 PUSH0 ADDR keeper GAS CALL POP "
            "PUSH0 PUSH0 MSTORE PUSH 32 PUSH0 PUSH 32 PUSH0 PUSH0 ADDR keeper GAS CALL POP "
            "PUSH 2 PUSH 32 MSTORE PUSH0 PUSH0 PUSH 32 PUSH 32 PUSH0 ADDR keeper GAS CALL PUSH 64 MSTORE "
            "PUSH0 PUSH 32 MSTORE PUSH 32 PUSH 32 PUSH 32 PUSH 32 PUSH0 ADDR keeper GAS CALL POP" + RET_MEM(96),
            extra={"keeper": account(code=keeper, nonce=1)})


def define_logs():
    data = bytes(range(0x30, 0x30 + 40))
    for count in range(5):
        topics = " ".join("PUSH %d" % (0x1000 + index) for index in reversed(range(count)))
        wrapped("log%d" % count, store_bytes(data) + " " + topics + " PUSH 40 PUSH0 LOG%d" % count, both=True)
    wrapped("log_empty_data_far_offset", "PUSH 5 PUSH0 PUSH32 %d LOG1" % MAX, both=True)
    wrapped("log_expands_memory", "PUSH 100 PUSH 1000 LOG0 MSIZE" + RET_TOP, both=True)
    emitter = asm("PUSH 0xaa PUSH0 MSTORE PUSH 0x77 PUSH 32 PUSH0 LOG1 PUSH0 CALLDATALOAD @fail JUMPI STOP "
                  "fail: JUMPDEST PUSH0 PUSH0 REVERT")
    wrapped("log_reverted_frame_dropped",
            "PUSH 1 PUSH0 MSTORE PUSH0 PUSH0 PUSH 32 PUSH0 PUSH0 ADDR emitter GAS CALL "
            "PUSH0 PUSH0 MSTORE PUSH0 PUSH0 PUSH 32 PUSH0 PUSH0 ADDR emitter GAS CALL ADD PUSH 1 PUSH0 PUSH0 LOG1",
            extra={"emitter": account(code=emitter, nonce=1)}, mode=MODE_SIM)


def call_frame(kind, target, gas="GAS", value=None, in_offset=0, in_size=0, out_offset=0, out_size=0):
    text = "PUSH %d PUSH %d PUSH %d PUSH %d " % (out_size, out_offset, in_size, in_offset)
    if kind in ("CALL", "CALLCODE"):
        text += "PUSH %d " % (value or 0)
    text += "ADDR %s %s %s" % (target, gas, kind)
    return text


def define_calls():
    echo = asm("CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY CALLDATASIZE PUSH0 RETURN")
    context = asm("ADDRESS PUSH0 MSTORE CALLER PUSH 32 MSTORE CALLVALUE PUSH 64 MSTORE PUSH 1 SLOAD PUSH 96 MSTORE "
                  "PUSH 128 PUSH0 RETURN")
    reverter = asm("PUSH 0xfeedface PUSH0 MSTORE PUSH 1 PUSH 2 SSTORE PUSH 4 PUSH 28 REVERT")
    crasher = asm("PUSH 1 PUSH 2 SSTORE INVALID")
    gas_reporter = asm("GAS" + RET_TOP)
    writer = asm("PUSH 0x99 PUSH 1 SSTORE CALLER PUSH 2 SSTORE STOP")
    logger = asm("PUSH0 PUSH0 LOG0 STOP")
    extra = {
        "echo": account(code=echo, nonce=1),
        "context": account(code=context, nonce=1, storage={1: 0x1111}),
        "reverter": account(code=reverter, nonce=1),
        "crasher": account(code=crasher, nonce=1),
        "gas_reporter": account(code=gas_reporter, nonce=1),
        "writer": account(code=writer, nonce=1),
        "logger": account(code=logger, nonce=1),
        "funded": account(balance=5),
    }
    payload = bytes(range(0x40, 0x40 + 40))
    wrapped("call_echo_full_output", store_bytes(payload) + " " +
            call_frame("CALL", "echo", in_size=40, out_offset=64, out_size=40) +
            " PUSH 128 MSTORE RETURNDATASIZE PUSH 160 MSTORE" + RET_MEM(192), extra=extra)
    wrapped("call_echo_truncated_output", store_bytes(payload) + " " +
            call_frame("CALL", "echo", in_size=40, out_offset=64, out_size=7) +
            " PUSH 128 MSTORE RETURNDATASIZE PUSH 160 MSTORE" + RET_MEM(192), extra=extra)
    wrapped("call_echo_oversized_output", store_bytes(payload) + " PUSH32 %d PUSH 96 MSTORE " % MAX +
            call_frame("CALL", "echo", in_size=40, out_offset=64, out_size=64) +
            " PUSH 128 MSTORE" + RET_MEM(160), extra=extra)
    wrapped("call_output_region_expands_memory", call_frame("CALL", "echo", out_offset=1000, out_size=64) +
            " MSIZE" + RET_TOP, extra=extra)
    wrapped("call_input_region_expands_memory", call_frame("CALL", "echo", in_offset=2000, in_size=64) +
            " MSIZE PUSH0 MSTORE RETURNDATASIZE PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    for kind in ["CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"]:
        value = 3 if kind in ("CALL", "CALLCODE") else None
        wrapped("context_%s" % kind.lower(), call_frame(kind, "context", value=value, out_size=128) +
                " PUSH 128 MSTORE SELFBALANCE PUSH 160 MSTORE ADDR context BALANCE PUSH 192 MSTORE" + RET_MEM(224),
                extra=extra, value=10, storage={1: 0x2222})
    wrapped("call_revert_returns_data", call_frame("CALL", "reverter", out_size=32) +
            " PUSH 32 MSTORE RETURNDATASIZE PUSH 64 MSTORE PUSH 4 PUSH0 PUSH 96 RETURNDATACOPY" + RET_MEM(128),
            extra=extra)
    wrapped("call_halt_consumes_gas", "PUSH 0x77 PUSH0 MSTORE " + call_frame("CALL", "crasher", gas="PUSH 50000", out_size=32) +
            " PUSH 32 MSTORE RETURNDATASIZE PUSH 64 MSTORE GAS PUSH 96 MSTORE" + RET_MEM(128), extra=extra)
    wrapped("call_all_but_one_64th", call_frame("CALL", "gas_reporter", gas="PUSH32 %d" % MAX, out_size=32) +
            " PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    wrapped("call_gas_opcode_request", call_frame("CALL", "gas_reporter", gas="GAS", out_size=32) +
            " PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    wrapped("call_explicit_gas", call_frame("CALL", "gas_reporter", gas="PUSH 5000", out_size=32) +
            " PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    wrapped("call_value_stipend_added", call_frame("CALL", "gas_reporter", gas="PUSH 5000", value=1, out_size=32) +
            " PUSH 32 MSTORE" + RET_MEM(64), extra=extra, value=10)
    wrapped("call_value_zero_gas_stipend_only", call_frame("CALL", "gas_reporter", gas="PUSH0", value=1, out_size=32) +
            " PUSH 32 MSTORE" + RET_MEM(64), extra=extra, value=10)
    wrapped("call_stipend_cannot_sstore", call_frame("CALL", "writer", gas="PUSH0", value=1) +
            " PUSH0 MSTORE ADDR writer BALANCE PUSH 32 MSTORE" + RET_MEM(64), extra=extra, value=10)
    wrapped("call_stipend_can_log", call_frame("CALL", "logger", gas="PUSH0", value=1) + RET_TOP, extra=extra, value=10)
    wrapped("call_cold_then_warm", call_frame("CALL", "echo") + " " + call_frame("CALL", "echo") + " ADD" + RET_TOP,
            extra=extra)
    wrapped("call_value_new_account", call_frame("CALL", "nobody", value=4) +
            " PUSH0 MSTORE ADDR nobody BALANCE PUSH 32 MSTORE SELFBALANCE PUSH 64 MSTORE" + RET_MEM(96), extra=extra,
            value=10)
    wrapped("call_value_existing_account", call_frame("CALL", "funded", value=4) +
            " PUSH0 MSTORE ADDR funded BALANCE PUSH 32 MSTORE" + RET_MEM(64), extra=extra, value=10)
    wrapped("call_zero_value_new_account", call_frame("CALL", "nobody") + RET_TOP, extra=extra)
    wrapped("call_value_exceeds_balance", call_frame("CALL", "funded", value=11) +
            " PUSH0 MSTORE ADDR funded BALANCE PUSH 32 MSTORE GAS PUSH 64 MSTORE" + RET_MEM(96), extra=extra, value=10)
    wrapped("callcode_value_exceeds_balance", call_frame("CALLCODE", "funded", value=11) + RET_TOP, extra=extra,
            value=10)
    wrapped("call_value_to_self", "CALLDATASIZE @inner JUMPI PUSH0 PUSH0 PUSH 1 PUSH0 PUSH 6 ADDRESS GAS CALL "
            "PUSH0 MSTORE SELFBALANCE PUSH 32 MSTORE" + RET_MEM(64) + " inner: JUMPDEST STOP", value=10)
    wrapped("call_new_account_out_of_gas", call_frame("CALL", "nobody", value=4) + RET_TOP, extra=extra, value=10,
            inner_gas=30000)
    wrapped("callcode_runs_in_caller_storage", call_frame("CALLCODE", "writer") +
            " POP PUSH 1 SLOAD PUSH0 MSTORE PUSH 2 SLOAD PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    wrapped("delegatecall_runs_in_caller_storage", call_frame("DELEGATECALL", "writer") +
            " POP PUSH 1 SLOAD PUSH0 MSTORE PUSH 2 SLOAD PUSH 32 MSTORE" + RET_MEM(64), extra=extra)
    wrapped("returndatacopy_exact", call_frame("CALL", "reverter") + " POP PUSH 4 PUSH0 PUSH0 RETURNDATACOPY" +
            RET_MEM(32), extra=extra)
    wrapped("returndatacopy_end_zero_len", call_frame("CALL", "reverter") + " POP PUSH0 PUSH 4 PUSH0 RETURNDATACOPY "
            "PUSH 1" + RET_TOP, extra=extra)
    wrapped("returndatacopy_past_end_zero_len", call_frame("CALL", "reverter") +
            " POP PUSH0 PUSH 5 PUSH0 RETURNDATACOPY PUSH 1" + RET_TOP, extra=extra)
    wrapped("returndatacopy_one_past", call_frame("CALL", "reverter") + " POP PUSH 4 PUSH 1 PUSH0 RETURNDATACOPY "
            "PUSH 1" + RET_TOP, extra=extra)
    wrapped("returndatacopy_offset_overflow", call_frame("CALL", "reverter") +
            " POP PUSH 4 PUSH32 %d PUSH0 RETURNDATACOPY PUSH 1" % MAX + RET_TOP, extra=extra)
    wrapped("returndata_cleared_by_empty_call", call_frame("CALL", "reverter") + " POP " +
            call_frame("CALL", "nobody") + " POP RETURNDATASIZE" + RET_TOP, extra=extra)
    wrapped("returndata_cleared_by_failed_value_call", call_frame("CALL", "reverter") + " POP " +
            call_frame("CALL", "funded", value=11) + " POP RETURNDATASIZE" + RET_TOP, extra=extra, value=10)
    static_cases = {
        "sstore": "PUSH 1 PUSH0 SSTORE",
        "tstore": "PUSH 1 PUSH0 TSTORE",
        "log": "PUSH0 PUSH0 LOG0",
        "create": "PUSH0 PUSH0 PUSH0 CREATE",
        "create2": "PUSH0 PUSH0 PUSH0 PUSH0 CREATE2",
        "selfdestruct": "PUSH0 SELFDESTRUCT",
        "call_value": "PUSH0 PUSH0 PUSH0 PUSH0 PUSH 1 PUSH 0x1234 GAS CALL",
        "call_zero_value": "PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 PUSH 0x1234 GAS CALL",
        "callcode_value": "PUSH0 PUSH0 PUSH0 PUSH0 PUSH 1 PUSH 0x1234 GAS CALLCODE",
        "sload_tload": "PUSH0 SLOAD PUSH0 TLOAD",
        "nested_write": call_frame("CALL", "writer"),
    }
    for name, body in static_cases.items():
        accounts = dict(extra)
        accounts["restricted"] = account(code=asm(body + " PUSH 1" + RET_TOP), nonce=1, balance=9)
        wrapped("static_%s" % name, call_frame("STATICCALL", "restricted", gas="PUSH 200000", out_size=32) +
                " PUSH 32 MSTORE GAS PUSH 64 MSTORE" + RET_MEM(96), extra=accounts)
    climber = asm("PUSH0 CALLDATALOAD PUSH 1 ADD DUP1 PUSH0 MSTORE PUSH 32 PUSH0 PUSH 32 PUSH0 PUSH0 ADDRESS GAS CALL "
                  "POP PUSH 32 PUSH0 RETURN")
    wrapped("recursion_until_gas_runs_out", climber, inner_gas=5_000_000)
    wrapped("recursion_small_gas", climber, inner_gas=100_000)
    wrapped("identity_precompile", store_bytes(payload) + " " +
            call_frame("CALL", "echo", in_size=40, out_offset=64, out_size=40).replace("ADDR echo", "PUSH 4") +
            " PUSH 128 MSTORE RETURNDATASIZE PUSH 160 MSTORE GAS PUSH 192 MSTORE" + RET_MEM(224))
    wrapped("identity_precompile_exact_gas", store_bytes(payload) + " PUSH0 PUSH0 PUSH 40 PUSH0 PUSH0 PUSH 4 PUSH 21 "
            "CALL PUSH 128 MSTORE RETURNDATASIZE PUSH 160 MSTORE" + RET_MEM(192))
    wrapped("identity_precompile_short_gas", store_bytes(payload) + " PUSH0 PUSH0 PUSH 40 PUSH0 PUSH0 PUSH 4 PUSH 20 "
            "CALL PUSH 128 MSTORE RETURNDATASIZE PUSH 160 MSTORE GAS PUSH 192 MSTORE" + RET_MEM(224))
    wrapped("identity_precompile_static_and_delegate", store_bytes(payload) +
            " PUSH 40 PUSH 64 PUSH 40 PUSH0 PUSH 4 GAS STATICCALL PUSH 40 PUSH 128 PUSH 20 PUSH0 PUSH 4 GAS "
            "DELEGATECALL ADD PUSH 192 MSTORE" + RET_MEM(224))
    wrapped("identity_precompile_with_value", "PUSH0 PUSH0 PUSH0 PUSH0 PUSH 2 PUSH 4 PUSH0 CALL PUSH0 MSTORE "
            "SELFBALANCE PUSH 32 MSTORE" + RET_MEM(64), value=10)
    wrapped("precompile_addresses_are_warm", "PUSH 4 BALANCE POP PUSH 9 EXTCODESIZE PUSH 1 EXTCODEHASH ADD" + RET_TOP)


def define_accounts():
    contract = asm("PUSH 1 PUSH 2 ADD STOP")
    extra = {
        "contract": account(code=contract, nonce=1, balance=77),
        "funded": account(balance=5),
        "nonce_only": account(nonce=3),
    }
    wrapped("balance_cold_then_warm", "ADDR funded BALANCE ADDR funded BALANCE ADD" + RET_TOP, extra=extra)
    wrapped("balance_missing", "ADDR nobody BALANCE" + RET_TOP, extra=extra)
    wrapped("balance_self_and_caller_and_origin", "ADDRESS BALANCE CALLER BALANCE ADD ORIGIN BALANCE POP" + RET_TOP,
            extra=extra, balance=9)
    wrapped("balance_coinbase_warm", "COINBASE BALANCE" + RET_TOP, extra=extra)
    wrapped("balance_dirty_upper_bits", "ADDR funded PUSH32 %d OR BALANCE" % (0xABCD << 160) + RET_TOP, extra=extra)
    wrapped("extcodesize_kinds", "ADDR contract EXTCODESIZE PUSH0 MSTORE ADDR funded EXTCODESIZE PUSH 32 MSTORE "
            "ADDR nobody EXTCODESIZE PUSH 64 MSTORE ADDRESS EXTCODESIZE PUSH 96 MSTORE" + RET_MEM(128), extra=extra)
    wrapped("extcodehash_kinds", "ADDR contract EXTCODEHASH PUSH0 MSTORE ADDR funded EXTCODEHASH PUSH 32 MSTORE "
            "ADDR nobody EXTCODEHASH PUSH 64 MSTORE ADDR nonce_only EXTCODEHASH PUSH 96 MSTORE "
            "PUSH 4 EXTCODEHASH PUSH 128 MSTORE" + RET_MEM(160), extra=extra)
    wrapped("extcodecopy_overrun", "PUSH 32 PUSH 2 PUSH 1 ADDR contract EXTCODECOPY MSIZE PUSH 64 MSTORE" + RET_MEM(96),
            extra=extra)
    wrapped("extcodecopy_missing_account", "PUSH 1 PUSH0 MSTORE8 PUSH 32 PUSH0 PUSH0 ADDR nobody EXTCODECOPY"
            + RET_MEM(32), extra=extra)
    wrapped("extcodecopy_cold_out_of_gas", "PUSH 32 PUSH0 PUSH0 ADDR contract EXTCODECOPY", extra=extra, inner_gas=2610)


def define_create():
    runtime = asm("PUSH 42" + RET_TOP)
    simple = initcode_for(runtime)
    inspector = asm("ADDRESS PUSH0 MSTORE CALLER PUSH 32 MSTORE CALLVALUE PUSH 64 MSTORE CODESIZE PUSH 96 MSTORE "
                    "CALLDATASIZE PUSH 128 MSTORE ADDRESS EXTCODESIZE PUSH 160 MSTORE SELFBALANCE PUSH 192 MSTORE "
                    "ADDRESS EXTCODEHASH PUSH 224 MSTORE PUSH 256 PUSH0 RETURN")
    reader = asm("PUSH0 CALLDATALOAD SLOAD" + RET_TOP)
    probe_created = (" DUP1 PUSH0 MSTORE DUP1 EXTCODESIZE PUSH 32 MSTORE DUP1 EXTCODEHASH PUSH 64 MSTORE "
                     "DUP1 BALANCE PUSH 96 MSTORE")
    wrapped("create_simple", store_bytes(simple) + " PUSH %d PUSH0 PUSH0 CREATE" % len(simple) + probe_created +
            " PUSH0 PUSH0 PUSH 32 PUSH 128 PUSH0 PUSH0 DUP7 GAS CALL PUSH 160 MSTORE" + RET_MEM(192))
    wrapped("create_twice_nonce_increments", store_bytes(simple) + " PUSH %d PUSH0 PUSH0 CREATE PUSH 64 MSTORE "
            "PUSH %d PUSH0 PUSH0 CREATE PUSH 96 MSTORE PUSH 64 PUSH 64 RETURN" % (len(simple), len(simple)))
    wrapped("create_with_value", store_bytes(simple) + " PUSH %d PUSH0 PUSH 6 CREATE" % len(simple) + probe_created +
            " SELFBALANCE PUSH 128 MSTORE" + RET_MEM(160), value=10)
    wrapped("create_value_exceeds_balance", store_bytes(simple) + " PUSH %d PUSH0 PUSH 11 CREATE PUSH0 MSTORE GAS "
            "PUSH 32 MSTORE" % len(simple) + RET_MEM(64), value=10)
    wrapped("create_empty_initcode", "PUSH0 PUSH0 PUSH0 CREATE" + probe_created + RET_MEM(128))
    wrapped("create2_simple", store_bytes(simple) + " PUSH 0x5a17 PUSH %d PUSH0 PUSH0 CREATE2" % len(simple) +
            probe_created + RET_MEM(128))
    wrapped("create2_salt_changes_address", store_bytes(simple) + " PUSH32 %d PUSH %d PUSH0 PUSH0 CREATE2" %
            (MAX, len(simple)) + probe_created + RET_MEM(128))
    wrapped("create2_repeat_collides", store_bytes(simple) + " PUSH 0x5a17 PUSH %d PUSH0 PUSH0 CREATE2 PUSH 64 MSTORE "
            "PUSH 0x5a17 PUSH %d PUSH0 PUSH0 CREATE2 PUSH 96 MSTORE GAS PUSH 128 MSTORE PUSH 96 PUSH 64 RETURN" %
            (len(simple), len(simple)))
    wrapped("create_inspects_context", store_bytes(inspector) + " PUSH %d PUSH0 PUSH 3 CREATE" % len(inspector) +
            " PUSH 256 PUSH0 PUSH0 DUP4 EXTCODECOPY" + RET_MEM(256), value=10, both=True)
    reverting = asm("PUSH 0xbadc0de PUSH0 MSTORE PUSH 1 PUSH 1 SSTORE PUSH 4 PUSH 28 REVERT")
    wrapped("create_reverts_with_data", store_bytes(reverting) + " PUSH %d PUSH0 PUSH0 CREATE PUSH 64 MSTORE "
            "RETURNDATASIZE PUSH 96 MSTORE PUSH 4 PUSH0 PUSH 128 RETURNDATACOPY PUSH 96 PUSH 64 RETURN" % len(reverting))
    wrapped("create_success_clears_returndata", store_bytes(simple) + " PUSH %d PUSH0 PUSH0 CREATE POP RETURNDATASIZE"
            % len(simple) + RET_TOP)
    halting = asm("PUSH 1 PUSH 1 SSTORE INVALID")
    wrapped("create_halts", store_bytes(halting) + " PUSH %d PUSH0 PUSH0 CREATE PUSH 64 MSTORE RETURNDATASIZE "
            "PUSH 96 MSTORE GAS PUSH 128 MSTORE PUSH 96 PUSH 64 RETURN" % len(halting), inner_gas=200_000)
    ef_code = asm("PUSH 0xef PUSH0 MSTORE8 PUSH 1 PUSH0 RETURN")
    wrapped("create_ef_prefix_rejected", store_bytes(ef_code) + " PUSH %d PUSH0 PUSH0 CREATE PUSH 64 MSTORE GAS "
            "PUSH 96 MSTORE PUSH 64 PUSH 64 RETURN" % len(ef_code), inner_gas=200_000)
    fe_code = asm("PUSH 0xfe PUSH0 MSTORE8 PUSH 1 PUSH0 RETURN")
    wrapped("create_fe_prefix_allowed", store_bytes(fe_code) + " PUSH %d PUSH0 PUSH0 CREATE" % len(fe_code) +
            probe_created + RET_MEM(128))
    ef_second = asm("PUSH 0xef PUSH 1 MSTORE8 PUSH 2 PUSH0 RETURN")
    wrapped("create_ef_second_byte_allowed", store_bytes(ef_second) + " PUSH %d PUSH0 PUSH0 CREATE" % len(ef_second) +
            probe_created + RET_MEM(128))
    for size, label in [(24576, "at_limit"), (24577, "over_limit")]:
        big = asm("PUSH2 %d PUSH0 RETURN" % size)
        wrapped("create_code_size_%s" % label, store_bytes(big) + " PUSH %d PUSH0 PUSH0 CREATE DUP1 ISZERO ISZERO "
                "PUSH0 MSTORE EXTCODESIZE PUSH 32 MSTORE GAS PUSH 64 MSTORE" % len(big) + RET_MEM(96),
                inner_gas=8_000_000)
    for size, label in [(49152, "at_limit"), (49153, "over_limit")]:
        wrapped("create_initcode_size_%s" % label, "PUSH3 %d PUSH0 PUSH0 CREATE ISZERO PUSH0 MSTORE GAS PUSH 32 MSTORE"
                % size + RET_MEM(64), inner_gas=2_000_000)
        wrapped("create2_initcode_size_%s" % label, "PUSH0 PUSH3 %d PUSH0 PUSH0 CREATE2 ISZERO PUSH0 MSTORE GAS "
                "PUSH 32 MSTORE" % size + RET_MEM(64), inner_gas=2_000_000)
    deposit = asm("PUSH2 2000 PUSH0 RETURN")
    for gas, label in [(500_000, "enough"), (420_000, "out_of_gas")]:
        wrapped("create_deposit_%s" % label, store_bytes(deposit) + " PUSH %d PUSH0 PUSH0 CREATE DUP1 ISZERO ISZERO "
                "PUSH0 MSTORE EXTCODESIZE PUSH 32 MSTORE GAS PUSH 64 MSTORE" % len(deposit) + RET_MEM(96),
                inner_gas=gas)
    nested = initcode_for(asm("STOP"))
    factory_init = asm(store_bytes(nested) + " PUSH %d PUSH0 PUSH0 CREATE PUSH0 MSTORE PUSH 32 PUSH0 RETURN" %
                       len(nested))
    wrapped("create_nested_uses_nonce_one", store_bytes(factory_init) + " PUSH %d PUSH0 PUSH0 CREATE DUP1 PUSH0 MSTORE "
            "PUSH 32 PUSH 32 PUSH0 PUSH0 DUP5 EXTCODECOPY" % len(factory_init) + RET_MEM(64))
    return simple, reader


def define_selfdestruct():
    bomb = asm("ADDR heir SELFDESTRUCT")
    self_bomb = asm("ADDRESS SELFDESTRUCT")
    extra = {
        "bomb": account(code=bomb, nonce=1, balance=50),
        "self_bomb": account(code=self_bomb, nonce=1, balance=60),
        "heir_funded": account(balance=1),
    }
    report = (" PUSH0 MSTORE ADDR bomb BALANCE PUSH 32 MSTORE ADDR heir BALANCE PUSH 64 MSTORE ADDR bomb EXTCODESIZE "
              "PUSH 96 MSTORE GAS PUSH 128 MSTORE")
    wrapped("selfdestruct_existing_keeps_code", call_frame("CALL", "bomb", gas="PUSH 100000") + report + RET_MEM(160),
            extra=extra, both=True)
    wrapped("selfdestruct_existing_to_self_keeps_balance", call_frame("CALL", "self_bomb", gas="PUSH 100000") +
            " PUSH0 MSTORE ADDR self_bomb BALANCE PUSH 32 MSTORE GAS PUSH 64 MSTORE" + RET_MEM(96), extra=extra,
            both=True)
    wrapped("selfdestruct_out_of_gas_new_account", call_frame("CALL", "bomb", gas="PUSH 30000") + report + RET_MEM(160),
            extra=extra)
    funded_bomb = asm("ADDR heir_funded SELFDESTRUCT")
    accounts = dict(extra)
    accounts["bomb"] = account(code=funded_bomb, nonce=1, balance=50)
    wrapped("selfdestruct_existing_beneficiary", call_frame("CALL", "bomb", gas="PUSH 30000") +
            " PUSH0 MSTORE ADDR heir_funded BALANCE PUSH 32 MSTORE GAS PUSH 64 MSTORE" + RET_MEM(96), extra=accounts)
    empty_bomb = dict(extra)
    empty_bomb["bomb"] = account(code=bomb, nonce=1, balance=0)
    wrapped("selfdestruct_zero_balance_no_new_account_charge", call_frame("CALL", "bomb", gas="PUSH 30000") + report +
            RET_MEM(160), extra=empty_bomb)
    warm = asm("ADDR heir BALANCE POP ADDR heir SELFDESTRUCT")
    warm_accounts = dict(extra)
    warm_accounts["bomb"] = account(code=warm, nonce=1, balance=50)
    wrapped("selfdestruct_warm_beneficiary", call_frame("CALL", "bomb", gas="PUSH 100000") + report + RET_MEM(160),
            extra=warm_accounts)
    ephemeral_runtime = asm("ADDR heir SELFDESTRUCT")
    ephemeral = initcode_for(ephemeral_runtime)
    program = (store_bytes(ephemeral) + " PUSH %d PUSH0 PUSH 9 CREATE DUP1 PUSH0 SSTORE "
               "PUSH0 PUSH0 PUSH0 PUSH0 PUSH 2 DUP6 GAS CALL PUSH0 MSTORE DUP1 BALANCE PUSH 32 MSTORE "
               "DUP1 EXTCODESIZE PUSH 64 MSTORE ADDR heir BALANCE PUSH 96 MSTORE "
               "PUSH0 PUSH0 PUSH0 PUSH0 PUSH 1 DUP6 GAS CALL PUSH 128 MSTORE DUP1 BALANCE PUSH 160 MSTORE"
               % len(ephemeral) + RET_MEM(192))
    combined = asm("CALLDATASIZE @second JUMPI " + program + " second: JUMPDEST " +
                   "PUSH0 SLOAD DUP1 EXTCODESIZE PUSH0 MSTORE DUP1 BALANCE PUSH 32 MSTORE EXTCODEHASH PUSH 64 MSTORE "
                   "ADDR heir BALANCE PUSH 96 MSTORE" + RET_MEM(128))
    accounts = {
        "harness": account(code=harness("target", 2_000_000), nonce=1),
        "target": account(code=combined, nonce=1, balance=0),
    }
    add_case("selfdestruct_created_in_tx_then_gone", MODE_SIM, accounts,
             [call("harness", value=20), call("harness", data=b"\x01")])
    add_case("selfdestruct_created_in_tx_same_call_view", MODE_CALL, accounts, [call("harness", value=20)])
    init_bomb = asm("ADDR heir SELFDESTRUCT")
    wrapped("selfdestruct_inside_initcode", store_bytes(init_bomb) + " PUSH %d PUSH0 PUSH 9 CREATE DUP1 PUSH0 MSTORE "
            "DUP1 BALANCE PUSH 32 MSTORE EXTCODESIZE PUSH 64 MSTORE ADDR heir BALANCE PUSH 96 MSTORE" % len(init_bomb) +
            RET_MEM(128), value=20, both=True)


def define_delegation():
    logic = asm("ADDRESS PUSH0 MSTORE CALLER PUSH 32 MSTORE PUSH 1 SLOAD PUSH 64 MSTORE CODESIZE PUSH 96 MSTORE "
                "PUSH 128 PUSH0 RETURN")
    designator = lambda label: bytes.fromhex("ef0100" + addr(label))
    extra = {
        "logic": account(code=logic, nonce=1, storage={1: 0xAAAA}),
        "delegated": account(code=designator("logic"), nonce=1, storage={1: 0xBBBB}, balance=3),
        "delegated_to_precompile": account(code=bytes.fromhex("ef0100" + "00" * 19 + "04"), nonce=1),
        "delegated_to_nobody": account(code=designator("nobody"), nonce=1),
        "delegated_chain": account(code=designator("delegated"), nonce=1),
        "delegated_to_self": account(code=designator("delegated_to_self"), nonce=1),
    }
    for kind in ["CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"]:
        wrapped("delegation_%s" % kind.lower(), call_frame(kind, "delegated", out_size=128) + " PUSH 128 MSTORE GAS "
                "PUSH 160 MSTORE" + RET_MEM(192), extra=extra, storage={1: 0xCCCC})
    wrapped("delegation_cold_then_warm", call_frame("CALL", "delegated") + " POP GAS " + call_frame("CALL", "delegated")
            + " POP GAS SWAP1 SUB" + RET_TOP, extra=extra)
    wrapped("delegation_target_prewarmed", "ADDR logic BALANCE POP " + call_frame("CALL", "delegated") + RET_TOP,
            extra=extra)
    wrapped("delegation_extcode_views", "ADDR delegated EXTCODESIZE PUSH0 MSTORE ADDR delegated EXTCODEHASH "
            "PUSH 32 MSTORE PUSH 32 PUSH0 PUSH 64 ADDR delegated EXTCODECOPY GAS PUSH 96 MSTORE" + RET_MEM(128),
            extra=extra)
    for label in ["delegated_to_precompile", "delegated_to_nobody", "delegated_chain", "delegated_to_self"]:
        wrapped("delegation_%s" % label, "PUSH 0x77 PUSH0 MSTORE " +
                call_frame("CALL", label, gas="PUSH 100000", in_size=32, out_offset=32, out_size=32) +
                " PUSH 64 MSTORE RETURNDATASIZE PUSH 96 MSTORE GAS PUSH 128 MSTORE" + RET_MEM(160), extra=extra)
    wrapped("delegation_value_call_out_of_gas_after_target_load", call_frame("CALL", "delegated", value=1) + RET_TOP,
            extra=extra, value=5, inner_gas=2600 + 2600 + 9000 + 21 - 1)
    accounts = {"caller": account(balance=10**19)}
    accounts.update(extra)
    for mode, suffix in [(MODE_CALL, ""), (MODE_SIM, "_sim")]:
        add_case("delegation_top_level" + suffix, mode, accounts, [call("delegated", data=b"\x01\x02")])
        add_case("delegation_top_level_to_precompile" + suffix, mode, accounts,
                 [call("delegated_to_precompile", data=b"\x01\x02")])


def define_top_level(simple):
    returner = asm("PUSH 0xabcdef PUSH0 MSTORE CALLDATASIZE PUSH 32 MSTORE CALLVALUE PUSH 64 MSTORE GAS PUSH 96 MSTORE "
                   "PUSH 128 PUSH0 RETURN")
    reverter = asm("PUSH 0xfeedface PUSH0 MSTORE PUSH 4 PUSH 28 REVERT")
    crasher = asm("PUSH 1 PUSH0 SSTORE INVALID")
    hungry = asm("loop: JUMPDEST @loop JUMP")
    accounts = {
        "returner": account(code=returner, nonce=1),
        "reverter": account(code=reverter, nonce=1),
        "crasher": account(code=crasher, nonce=1),
        "hungry": account(code=hungry, nonce=1),
        "funded": account(balance=5),
    }
    zero_heavy = bytes([0, 0, 0, 1, 0, 2, 0, 0, 3, 0] * 10)
    dense = bytes(range(1, 201))
    for mode, suffix in [(MODE_CALL, ""), (MODE_SIM, "_sim")]:
        add_case("top_level_return" + suffix, mode, accounts, [call("returner", data=zero_heavy, value=9)])
        add_case("top_level_revert" + suffix, mode, accounts, [call("reverter")])
        add_case("top_level_halt" + suffix, mode, accounts, [call("crasher", gas=100_000)])
        add_case("top_level_out_of_gas" + suffix, mode, accounts, [call("hungry", gas=60_000)])
        add_case("top_level_transfer_to_account" + suffix, mode, accounts, [call("funded", value=3)])
        add_case("top_level_transfer_to_new_account" + suffix, mode, accounts, [call("nobody", value=3)])
        add_case("top_level_create" + suffix, mode, accounts, [call(None, data=simple, value=2)])
        add_case("top_level_create_reverts" + suffix, mode, accounts, [call(None, data=reverter)])
        add_case("top_level_identity_precompile" + suffix, mode, accounts,
                 [call("0000000000000000000000000000000000000004", data=dense)])
    add_case("intrinsic_calldata_floor_dense", MODE_SIM, accounts, [call("funded", data=dense)])
    add_case("intrinsic_calldata_floor_zero_heavy", MODE_SIM, accounts, [call("funded", data=zero_heavy)])
    add_case("intrinsic_calldata_floor_vs_execution", MODE_SIM, accounts, [call("returner", data=dense)])
    add_case("intrinsic_create_initcode_words", MODE_SIM, accounts, [call(None, data=simple + bytes(70))])
    counter = asm("PUSH0 SLOAD PUSH 1 ADD DUP1 PUSH0 SSTORE PUSH 1 TLOAD PUSH 32 MSTORE PUSH 7 PUSH 1 TSTORE PUSH0 MSTORE"
                  + RET_MEM(64))
    sequence = dict(accounts)
    sequence["counter"] = account(code=counter, nonce=1, storage={0: 41})
    add_case("sequence_storage_and_transient_across_transactions", MODE_SIM, sequence,
             [call("counter"), call("counter"), call("counter")])
    toggler = asm("PUSH0 SLOAD ISZERO PUSH0 SSTORE")
    sequence = dict(accounts)
    sequence["toggler"] = account(code=toggler, nonce=1, storage={0: 1})
    add_case("sequence_sstore_original_resets_each_transaction", MODE_SIM, sequence,
             [call("toggler"), call("toggler"), call("toggler")])


def define_collisions(created, created2):
    runtime = asm("PUSH 42" + RET_TOP)
    simple = initcode_for(runtime)
    report = (" DUP1 PUSH0 MSTORE EXTCODESIZE PUSH 32 MSTORE GAS PUSH 64 MSTORE ADDR target PUSH 96 MSTORE")
    create = store_bytes(simple) + " PUSH %d PUSH0 PUSH0 CREATE" % len(simple) + report + RET_MEM(128)
    create2 = store_bytes(simple) + " PUSH 0x5a17 PUSH %d PUSH0 PUSH0 CREATE2" % len(simple) + report + RET_MEM(128)
    occupants = {
        "storage_only": account(storage={1: 1}),
        "nonce_only": account(nonce=1),
        "balance_only": account(balance=3),
        "code_only": account(code=asm("STOP")),
    }
    for label, occupant in occupants.items():
        wrapped("create_collision_%s" % label, create, extra={created: occupant}, inner_gas=200_000, both=True)
        wrapped("create2_collision_%s" % label, create2, extra={created2: occupant}, inner_gas=200_000)
    reader = asm("PUSH 1 SLOAD PUSH0 MSTORE PUSH 32 PUSH0 RETURN")
    reading = store_bytes(reader) + " PUSH %d PUSH0 PUSH0 CREATE" % len(reader)
    wrapped("create_over_balance_only_reads_empty_storage", reading + " PUSH 32 PUSH0 PUSH0 DUP4 EXTCODECOPY" +
            RET_MEM(32), extra={created: account(balance=3)})
    wrapped("create_over_storage_only_reads_storage", reading + " PUSH 32 PUSH0 PUSH0 DUP4 EXTCODECOPY" +
            RET_MEM(32), extra={created: account(storage={1: 0x1234})})


def created_address(outcomes, name):
    for case, results in outcomes:
        if case["name"] == name:
            return results[0][1][64 + 12:64 + 32].hex()
    raise SystemExit("missing case " + name)


def resolve(label):
    if label is None:
        return None
    if len(label) == 40 and all(character in "0123456789abcdef" for character in label):
        return label
    return addr(label)


def state_overrides(accounts):
    overrides = {}
    for low in list(range(1, 0x12)) + [0x100]:
        overrides["0x%040x" % low] = {"balance": "0x0", "nonce": "0x0"}
    for label, spec in accounts.items():
        entry = {"balance": hex(spec["balance"]), "nonce": hex(spec["nonce"]), "code": "0x" + spec["code"].hex()}
        entry["state"] = {"0x%064x" % key: "0x%064x" % value for key, value in spec["storage"].items()}
        overrides["0x" + resolve(label)] = entry
    return overrides


def classify_error(error, name):
    message = (error.get("message") or "").lower()
    data = error.get("data")
    if error.get("code") == 3 or "revert" in message:
        payload = data if isinstance(data, str) and data.startswith("0x") else "0x"
        return STATUS_REVERT, bytes.fromhex(payload[2:])
    for marker in HALT_MARKERS:
        if marker in message:
            sys.stderr.write("halt %s: %s\n" % (name, message))
            return STATUS_HALT, b""
    raise SystemExit("unclassified oracle error in %s: %r" % (name, error))


def run_case(case, block_tag, block_overrides, gas_price, url=None):
    overrides = state_overrides(case["accounts"])
    results = []
    if case["mode"] == MODE_CALL:
        assert len(case["calls"]) == 1
        item = case["calls"][0]
        request = {"from": "0x" + addr("caller"), "gas": hex(item["gas"]), "value": hex(item["value"]),
                   "data": "0x" + item["data"].hex()}
        if gas_price is not None:
            request["gasPrice"] = hex(gas_price)
        if item["access_list"]:
            request["accessList"] = access_list_json(item)
        if item["to"] is not None:
            request["to"] = "0x" + resolve(item["to"])
        params = [request, block_tag, overrides]
        if block_overrides is not None:
            params.append(block_overrides)
        response = rpc("eth_call", params, url)
        if "result" in response:
            results.append((STATUS_SUCCESS, bytes.fromhex(response["result"][2:]), 0, []))
        else:
            status, output = classify_error(response["error"], case["name"])
            results.append((status, output, 0, []))
        return results
    calls = []
    for item in case["calls"]:
        request = {"from": "0x" + addr("caller"), "gas": hex(item["gas"]), "value": hex(item["value"]),
                   "input": "0x" + item["data"].hex()}
        if item["to"] is not None:
            request["to"] = "0x" + resolve(item["to"])
        if item["access_list"]:
            request["accessList"] = access_list_json(item)
        calls.append(request)
    payload = {"blockStateCalls": [{"blockOverrides": block_overrides, "stateOverrides": overrides, "calls": calls}]}
    response = rpc("eth_simulateV1", [payload, block_tag], url)
    if "result" not in response:
        raise SystemExit("simulate failed in %s: %r" % (case["name"], response))
    for outcome in response["result"][0]["calls"]:
        output = bytes.fromhex(outcome["returnData"][2:])
        gas_used = int(outcome["gasUsed"], 16)
        logs = []
        for log in outcome.get("logs", []):
            logs.append((log["address"][2:], [topic[2:] for topic in log["topics"]], bytes.fromhex(log["data"][2:])))
        if int(outcome["status"], 16) == 1:
            results.append((STATUS_SUCCESS, output, gas_used, logs))
        else:
            status, error_output = classify_error(outcome.get("error", {}), case["name"])
            if status == STATUS_REVERT and len(output) != 0:
                error_output = output
            results.append((status, error_output, gas_used, logs))
    return results


def check_addresses_unused(block):
    labels = set()
    for case in CASES:
        for label in case["accounts"]:
            labels.add(label)
    labels.update(["nobody", "heir"])
    for label in sorted(labels):
        address = "0x" + resolve(label)
        if int(address, 16) < 0x10000:
            continue
        balance = rpc("eth_getBalance", [address, hex(block)])
        code = rpc("eth_getCode", [address, hex(block)])
        nonce = rpc("eth_getTransactionCount", [address, hex(block)])
        for response in (balance, code, nonce):
            if "result" not in response:
                raise SystemExit("state query failed for %s: %r" % (label, response))
        if int(balance["result"], 16) != 0 or code["result"] != "0x" or int(nonce["result"], 16) != 0:
            raise SystemExit("address for %s is in use on chain" % label)


def rust_bytes(data):
    return "\"" + data.hex() + "\""


def rust_array(hex_text):
    return "[" + ", ".join("0x%02x" % byte for byte in bytes.fromhex(hex_text)) + "]"


def rust_word(value):
    return "[" + ", ".join("0x%x" % ((value >> (64 * limb)) & ((1 << 64) - 1)) for limb in range(4)) + "]"


def emit(block, timestamp, block_hashes, chain_id, blob_base_fee, outcomes, fork_sets):
    lines = []
    client = rpc("web3_clientVersion", [])["result"]
    anvil_version = subprocess.run([ANVIL, "--version"], check=True, capture_output=True, text=True).stdout.splitlines()[0]
    lines.append("#[allow(dead_code)]")
    lines.append("pub const ORACLE_BASE_CLIENT: &str = \"%s\";" % client)
    lines.append("#[allow(dead_code)]")
    lines.append("pub const ORACLE_BASE_BLOCK: u64 = %d;" % block)
    lines.append("#[allow(dead_code)]")
    lines.append("pub const ORACLE_FORK_CLIENT: &str = \"%s\";" % anvil_version.strip())
    lines.append("pub const MODE_CALL: u8 = %d;" % MODE_CALL)
    lines.append("pub const MODE_SIM: u8 = %d;" % MODE_SIM)
    lines.append("pub const STATUS_SUCCESS: u8 = %d;" % STATUS_SUCCESS)
    lines.append("pub const STATUS_REVERT: u8 = %d;" % STATUS_REVERT)
    lines.append("pub const STATUS_HALT: u8 = %d;" % STATUS_HALT)
    lines.append("pub const ENV_NUMBER: u64 = %d;" % (block + 1))
    lines.append("pub const ENV_TIMESTAMP: u64 = %d;" % timestamp)
    lines.append("pub const ENV_GAS_LIMIT: u64 = %d;" % BLOCK_GAS_LIMIT)
    lines.append("pub const ENV_BASEFEE: u64 = %d;" % BASE_FEE)
    lines.append("pub const ENV_BLOB_BASEFEE: u64 = %d;" % blob_base_fee)
    lines.append("pub const ENV_CHAIN_ID: u64 = %d;" % chain_id)
    lines.append("pub const ENV_CALL_GAS_PRICE: u64 = %d;" % CALL_GAS_PRICE)
    lines.append("pub const ENV_SIM_GAS_PRICE: u64 = 0;")
    lines.append("pub const ENV_COINBASE: [u8; 20] = %s;" % rust_array(COINBASE))
    lines.append("pub const ENV_PREVRANDAO: [u8; 32] = %s;" % rust_array(PREVRANDAO))
    lines.append("pub const ENV_CALLER: [u8; 20] = %s;" % rust_array(addr("caller")))
    lines.append("pub const BLOCK_HASHES: &[(u64, [u8; 32])] = &[")
    for number, digest in block_hashes:
        lines.append("    (%d, %s)," % (number, rust_array(digest)))
    lines.append("];")
    emit_cases(lines, "CASES", outcomes)
    for name, fork_outcomes in fork_sets:
        emit_cases(lines, name, fork_outcomes)
    return "\n".join(lines) + "\n"


def emit_cases(lines, name, outcomes):
    lines.append("pub const %s: &[(" % name)
    lines.append("    &str,")
    lines.append("    u8,")
    lines.append("    &[([u8; 20], [u64; 4], u64, &str, &[([u64; 4], [u64; 4])])],")
    lines.append("    &[(")
    lines.append("        bool,")
    lines.append("        [u8; 20],")
    lines.append("        [u64; 4],")
    lines.append("        &str,")
    lines.append("        u64,")
    lines.append("        u8,")
    lines.append("        &str,")
    lines.append("        u64,")
    lines.append("        &[([u8; 20], &[[u8; 32]], &str)],")
    lines.append("        &[([u8; 20], &[[u64; 4]])],")
    lines.append("    )],")
    lines.append(")] = &[")
    for case, results in outcomes:
        lines.append("    (")
        lines.append("        \"%s\"," % case["name"])
        lines.append("        %d," % case["mode"])
        lines.append("        &[")
        for label, spec in case["accounts"].items():
            storage = ", ".join("(%s, %s)" % (rust_word(key), rust_word(value)) for key, value in spec["storage"].items())
            lines.append("            (%s, %s, %d, %s, &[%s])," % (
                rust_array(resolve(label)), rust_word(spec["balance"]), spec["nonce"], rust_bytes(spec["code"]), storage))
        lines.append("        ],")
        lines.append("        &[")
        for item, (status, output, gas_used, logs) in zip(case["calls"], results):
            is_create = item["to"] is None
            to = "00" * 20 if is_create else resolve(item["to"])
            log_text = ", ".join(
                "(%s, &[%s], %s)" % (rust_array(address), ", ".join(rust_array(topic) for topic in topics), rust_bytes(data))
                for address, topics, data in logs)
            access_text = ", ".join(
                "(%s, &[%s])" % (rust_array(resolve(label)), ", ".join(rust_word(slot) for slot in slots))
                for label, slots in item["access_list"])
            lines.append("            (%s, %s, %s, %s, %d, %d, %s, %d, &[%s], &[%s])," % (
                "true" if is_create else "false", rust_array(to), rust_word(item["value"]), rust_bytes(item["data"]),
                item["gas"], status, rust_bytes(output), gas_used, log_text, access_text))
        lines.append("        ],")
        lines.append("    ),")
    lines.append("];")


def define_fork_cases(fork):
    climber = asm("PUSH0 CALLDATALOAD PUSH 1 ADD DUP1 PUSH0 MSTORE PUSH 32 PUSH0 PUSH 32 PUSH0 PUSH0 ADDRESS GAS CALL "
                  "POP PUSH 32 PUSH0 RETURN")
    add_case("call_depth_limit", MODE_CALL, {"climber": account(code=climber, nonce=1)},
             [call("climber", gas=FORK_GAS)])
    wrapped("clz_not_activated", "PUSH 1 CLZ" + RET_TOP)
    wrapped("osaka_neighbours_still_valid", "PUSH 1 PUSH 2 SAR PUSH0 MSTORE PUSH 32 PUSH0 KECCAK256" + RET_TOP)
    logic = asm("ADDRESS PUSH0 MSTORE CALLER PUSH 32 MSTORE PUSH 1 SLOAD PUSH 64 MSTORE PUSH 96 PUSH0 RETURN")
    extra = {
        "logic": account(code=logic, nonce=1, storage={1: 0xAAAA}),
        "delegated": account(code=bytes.fromhex("ef0100" + addr("logic")), nonce=1, storage={1: 0xBBBB}),
    }
    if fork == "prague":
        wrapped("delegation_call", call_frame("CALL", "delegated", out_size=96) + " PUSH 96 MSTORE GAS PUSH 128 MSTORE"
                + RET_MEM(160), extra=extra)
        wrapped("delegation_extcodesize", "ADDR delegated EXTCODESIZE" + RET_TOP, extra=extra)
    wrapped("sstore_clear_refund_path", "PUSH0 PUSH0 SSTORE PUSH 7 PUSH0 SSTORE PUSH0 SLOAD" + RET_TOP, storage={0: 1})
    wrapped("tstore_mcopy_available", "PUSH 5 PUSH 1 TSTORE PUSH 1 TLOAD PUSH0 MSTORE PUSH 32 PUSH0 PUSH 32 MCOPY"
            + RET_MEM(64))
    wrapped("cold_call_and_value", call_frame("CALL", "nobody", value=1) + " GAS PUSH 32 MSTORE PUSH0 MSTORE"
            + RET_MEM(64), value=5)


def run_fork(fork):
    global CASES
    saved = CASES
    CASES = []
    define_fork_cases(fork)
    cases = CASES
    CASES = saved
    process = subprocess.Popen(
        [ANVIL, "--hardfork", fork, "--gas-limit", str(FORK_GAS * 10), "--port", str(ANVIL_PORT), "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ready = False
        for _ in range(100):
            try:
                rpc("eth_chainId", [], ANVIL_RPC)
                ready = True
                break
            except OSError:
                time.sleep(0.1)
        if not ready:
            raise SystemExit("anvil did not start")
        outcomes = []
        for case in cases:
            outcomes.append((case, run_case(case, "latest", None, None, ANVIL_RPC)))
        return outcomes
    finally:
        process.terminate()
        process.wait()


CAST = os.path.expanduser("~/.foundry/bin/cast")
AUTH_TARGET_CODE = asm("PUSH 1 PUSH0 SSTORE PUSH 1 PUSH 1 SSTORE PUSH 1 PUSH 2 SSTORE PUSH0 PUSH0 RETURN")
SECP_P = (1 << 256) - (1 << 32) - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
          0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def cast(arguments, stdin=None):
    result = subprocess.run([CAST] + arguments, check=True, capture_output=True, text=True, input=stdin)
    return result.stdout.strip()


def cast_keccak(data):
    return bytes.fromhex(cast(["keccak", "0x" + data.hex()])[2:])


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0] and (left[1] + right[1]) % SECP_P == 0:
        return None
    if left == right:
        slope = 3 * left[0] * left[0] * pow(2 * left[1], -1, SECP_P) % SECP_P
    else:
        slope = (right[1] - left[1]) * pow(right[0] - left[0], -1, SECP_P) % SECP_P
    x = (slope * slope - left[0] - right[0]) % SECP_P
    return (x, (slope * (left[0] - x) - left[1]) % SECP_P)


def point_mul(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def recover_address(digest, y_parity, r, s):
    y = pow((pow(r, 3, SECP_P) + 7) % SECP_P, (SECP_P + 1) // 4, SECP_P)
    if y & 1 != y_parity:
        y = SECP_P - y
    inverse = pow(r, -1, SECP_N)
    z = int.from_bytes(digest, "big")
    public = point_add(point_mul(s * inverse % SECP_N, (r, y)), point_mul((-z * inverse) % SECP_N, SECP_G))
    encoded = public[0].to_bytes(32, "big") + public[1].to_bytes(32, "big")
    return cast_keccak(encoded)[12:].hex()


def rlp_scalar(value):
    if value == 0:
        return b"\x80"
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(data) == 1 and data[0] < 0x80:
        return data
    return bytes([0x80 + len(data)]) + data


def rlp_items(encoded):
    assert encoded[0] >= 0xC0
    if encoded[0] >= 0xF8:
        width = encoded[0] - 0xF7
        position = 1 + width
    else:
        position = 1
    items = []
    while position < len(encoded):
        head = encoded[position]
        if head < 0x80:
            items.append(encoded[position:position + 1])
            position += 1
        else:
            size = head - 0x80
            assert size < 56
            items.append(encoded[position + 1:position + 1 + size])
            position += 1 + size
    return items


def sign_authorization_locally(secret, chain, delegate, nonce):
    payload = rlp_scalar(chain) + b"\x94" + bytes.fromhex(delegate) + rlp_scalar(nonce)
    digest = cast_keccak(b"\x05" + bytes([0xC0 + len(payload)]) + payload)
    ephemeral = int.from_bytes(hashlib.sha256(b"sidewinder-evm-vectors:ephemeral" + digest).digest(), "big") % SECP_N
    point = point_mul(ephemeral, SECP_G)
    r = point[0] % SECP_N
    s = pow(ephemeral, -1, SECP_N) * (int.from_bytes(digest, "big") + r * secret) % SECP_N
    y_parity = point[1] & 1
    if s > SECP_N // 2:
        s = SECP_N - s
        y_parity ^= 1
    body = payload + rlp_scalar(y_parity) + rlp_scalar(r) + rlp_scalar(s)
    assert 56 <= len(body) < 256
    return bytes([0xF8, len(body)]) + body


AUTH_PROBE_CODE = asm("PUSH0 CALLDATALOAD DUP1 EXTCODESIZE DUP1 PUSH0 PUSH0 DUP5 EXTCODECOPY PUSH0 RETURN")
AUTH_GAS = 1_000_000


def run_authorizations(block, chain_id, block_overrides):
    scenarios = [
        ("fresh_authority", None, 0, 0, b"", "d1"),
        ("funded_authority", None, 0, 1, b"", "d1"),
        ("universal_chain", 0, 0, 1, b"", "d1"),
        ("wrong_chain", 1, 0, 1, b"", "d1"),
        ("wrong_nonce", None, 7, 1, b"", "d1"),
        ("authority_has_code", None, 0, 1, bytes.fromhex("5f5ff3"), "d1"),
        ("redelegate", None, 0, 0, bytes.fromhex("ef0100" + "00" * 19 + "d2"), "d1"),
        ("clear_delegation", None, 0, 0, bytes.fromhex("ef0100" + "00" * 19 + "d2"), "00"),
    ]
    vectors = []
    for name, chain_override, nonce, balance, code, delegate_low in scenarios:
        key = "0x" + hashlib.sha256(("sidewinder-evm-vectors:auth:" + name).encode()).hexdigest()
        authority = cast(["wallet", "address", "--private-key", key])[2:].lower()
        for method in ["eth_getBalance", "eth_getTransactionCount"]:
            if int(rpc(method, ["0x" + authority, hex(block)])["result"], 16) != 0:
                raise SystemExit("authority address in use on chain for " + name)
        delegate = "00" * 19 + delegate_low
        auth_chain = chain_id if chain_override is None else chain_override
        if auth_chain == 0:
            signed = sign_authorization_locally(int(key, 16), auth_chain, delegate, nonce)
        else:
            signed = bytes.fromhex(cast(["wallet", "sign-auth", "0x" + delegate, "--private-key", key, "--nonce",
                                         str(nonce), "--chain", str(auth_chain)], stdin="")[2:])
        items = rlp_items(signed)
        assert int.from_bytes(items[0], "big") == auth_chain and items[1].hex() == delegate
        assert int.from_bytes(items[2], "big") == nonce
        y_parity = int.from_bytes(items[3], "big")
        r = int.from_bytes(items[4], "big")
        s = int.from_bytes(items[5], "big")
        payload = rlp_scalar(auth_chain) + b"\x94" + bytes.fromhex(delegate) + rlp_scalar(nonce)
        assert len(payload) < 56
        digest = cast_keccak(b"\x05" + bytes([0xC0 + len(payload)]) + payload)
        if recover_address(digest, y_parity, r, s) != authority:
            raise SystemExit("authorization digest does not recover the signer in " + name)
        entry = {"chainId": hex(auth_chain), "address": "0x" + delegate, "nonce": hex(nonce),
                 "yParity": hex(y_parity), "r": hex(r), "s": hex(s)}
        accounts = {
            "caller": account(balance=10**19),
            "auth_target": account(code=AUTH_TARGET_CODE, nonce=1),
            "auth_probe": account(code=AUTH_PROBE_CODE, nonce=1),
        }
        overrides = state_overrides(accounts)
        if balance or code:
            overrides["0x" + authority] = {"balance": hex(balance), "nonce": "0x0", "code": "0x" + code.hex()}
        sender = "0x" + addr("caller")
        with_auth = {"from": sender, "to": "0x" + addr("auth_target"), "gas": hex(AUTH_GAS),
                     "authorizationList": [entry]}
        probe = {"from": sender, "to": "0x" + addr("auth_probe"), "gas": hex(AUTH_GAS),
                 "input": "0x" + "00" * 12 + authority}
        request = {"blockStateCalls": [{"blockOverrides": block_overrides, "stateOverrides": overrides,
                                        "calls": [with_auth, probe, with_auth]}]}
        response = rpc("eth_simulateV1", [request, hex(block)])
        if "result" not in response:
            raise SystemExit("authorization simulate failed in %s: %r" % (name, response))
        calls = response["result"][0]["calls"]
        for outcome in calls:
            assert int(outcome["status"], 16) == 1
        vectors.append((name, auth_chain, delegate, nonce, y_parity, r, s, digest.hex(), authority, balance, code,
                        int(calls[0]["gasUsed"], 16), bytes.fromhex(calls[1]["returnData"][2:]),
                        int(calls[2]["gasUsed"], 16)))
    return vectors


def emit_authorizations(vectors):
    lines = []
    lines.append("pub const AUTH_GAS: u64 = %d;" % AUTH_GAS)
    lines.append("pub const AUTH_TARGET: [u8; 20] = %s;" % rust_array(addr("auth_target")))
    lines.append("pub const AUTH_TARGET_CODE: &str = \"%s\";" % AUTH_TARGET_CODE.hex())
    lines.append("pub const AUTH_CASES: &[(")
    lines.append("    &str,")
    lines.append("    (u64, [u8; 20], u64, u8, [u64; 4], [u64; 4]),")
    lines.append("    [u8; 32],")
    lines.append("    [u8; 20],")
    lines.append("    (u64, &str),")
    lines.append("    (u64, &str, u64),")
    lines.append(")] = &[")
    for name, chain, delegate, nonce, y, r, s, digest, authority, balance, code, gas, code_after, replay_gas in vectors:
        lines.append("    (\"%s\", (%d, %s, %d, %d, %s, %s), %s, %s, (%d, %s), (%d, %s, %d))," % (
            name, chain, rust_array(delegate), nonce, y, rust_word(r), rust_word(s), rust_array(digest),
            rust_array(authority), balance, rust_bytes(code), gas, rust_bytes(code_after), replay_gas))
    lines.append("];")
    return "\n".join(lines) + "\n"


def main():
    pinned = os.environ.get("SIDEWINDER_VECTOR_BLOCK", str(PINNED_BLOCK))
    tag = "latest" if pinned == "latest" else hex(int(pinned))
    latest = rpc("eth_getBlockByNumber", [tag, False])["result"]
    block = int(latest["number"], 16)
    timestamp = int(latest["timestamp"], 16) + 2
    chain_id = int(rpc("eth_chainId", [])["result"], 16)
    blob_base_fee = int(rpc("eth_blobBaseFee", [])["result"], 16)
    block_overrides = {
        "number": hex(block + 1),
        "time": hex(timestamp),
        "gasLimit": hex(BLOCK_GAS_LIMIT),
        "feeRecipient": "0x" + COINBASE,
        "prevRandao": "0x" + PREVRANDAO,
        "baseFeePerGas": hex(BASE_FEE),
    }
    block_hashes = []
    for offset in [1, 2, 255, 256, 257, 258]:
        number = block + 1 - offset
        header = rpc("eth_getBlockByNumber", [hex(number), False])["result"]
        block_hashes.append((number, header["hash"][2:]))
    define_arithmetic()
    define_environment()
    define_blockhash(block)
    define_memory()
    define_flow()
    define_storage()
    define_logs()
    define_calls()
    define_accounts()
    simple, _ = define_create()
    define_selfdestruct()
    define_delegation()
    define_top_level(simple)
    names = set()
    for case in CASES:
        if case["name"] in names:
            raise SystemExit("duplicate case name " + case["name"])
        names.add(case["name"])
    check_addresses_unused(block)
    outcomes = []
    for case in CASES:
        gas_price = CALL_GAS_PRICE if case["mode"] == MODE_CALL else None
        outcomes.append((case, run_case(case, hex(block), block_overrides, gas_price)))
    first_stage = len(CASES)
    define_collisions(created_address(outcomes, "create_simple"), created_address(outcomes, "create2_simple"))
    for case in CASES[first_stage:]:
        gas_price = CALL_GAS_PRICE if case["mode"] == MODE_CALL else None
        outcomes.append((case, run_case(case, hex(block), block_overrides, gas_price)))
    auth_vectors = run_authorizations(block, chain_id, block_overrides)
    fork_sets = [("PRAGUE_CASES", run_fork("prague")), ("CANCUN_CASES", run_fork("cancun"))]
    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(here, "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write(emit(block, timestamp, block_hashes, chain_id, blob_base_fee, outcomes, fork_sets))
        handle.write(emit_authorizations(auth_vectors))
    sys.stderr.write("wrote %d cases at block %d\n" % (len(CASES), block))


if __name__ == "__main__":
    main()
