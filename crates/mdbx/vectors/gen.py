#!/usr/bin/env python3
# Oracle script for crates/mdbx. Run: python3 -I crates/mdbx/vectors/gen.py
# Emits crates/mdbx/src/vectors.rs.
#
# Database fixture. The writer is libmdbx itself: mkdb.c (next to this file) is compiled
# against the amalgamated mdbx.c that reth vendors (MDBX_SRC, v0.13.12) and
# replays the put/del/commit script produced by build_script(). The expected table contents
# are tracked here in plain Python dicts and sorted with Python's bytes ordering, so the
# reader in the crate is compared against libmdbx's writer and an independent model.
# The page size is 512 so that a small file still has multi-level trees, large (overflow)
# values, DUPSORT sub-pages, nested DUPSORT trees and DUPFIXED pages. Only the pages below
# first_unallocated are emitted. States are recorded for the last two commits, so that the
# reader can be tested for falling back to the previous meta page.
#
# reth vectors.
#   encode_*()     Compact encoders written from the reth sources, independent of the crate:
#                  reth-codecs 0.8.2 (src/lib.rs, src/alloy/header.rs, derive bit sizes in
#                  reth-codecs-derive/src/compact/mod.rs), reth-primitives-traits 0.8.2
#                  (src/account.rs, src/storage.rs), reth crates/stages/types/src/checkpoints.rs.
#   HOLESKY        the official backwards-compatibility vector, parsed at run time out of
#                  reth-codecs src/alloy/header.rs (RETH_CODECS_SRC).
#   CAPTURED_*     raw values read from the local Base mainnet reth datadir (mdbx txnid
#                  79806570, 2026-12-18) with this crate, and compared at capture time with
#                  eth_getBalance / eth_getTransactionCount / eth_getStorageAt / eth_getCode
#                  on the same node for dormant accounts and slots. Captured bytecodes
#                  are re-checked here with web3_sha3 when the RPC is reachable.

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
MDBX_SRC = os.path.expanduser(os.environ.get("MDBX_SRC") or sys.exit(
    "set MDBX_SRC to crates/storage/libmdbx-rs/mdbx-sys/libmdbx of a reth checkout"))
RETH_CODECS_SRC = os.environ.get(
    "RETH_CODECS_SRC",
    os.path.expanduser("~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/reth-codecs-0.8.2"))
RPC = os.environ.get("SW_BASE_RPC", "")
PAGE_SIZE = 512
DUPSORT = 0x04
DUPFIXED = 0x10


def rnd(tag, index, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"%s/%d/%d" % (tag, index, counter)).digest()
        counter += 1
    return out[:length]


class Script:
    def __init__(self):
        self.lines = []
        self.flags = {}
        self.model = {}
        self.states = []

    def table(self, name, flags):
        self.flags[name] = flags
        self.model[name] = {}
        self.lines.append("table %s %d" % (name, flags))

    def put(self, name, key, value):
        self.lines.append("put %s %s %s" % (name, key.hex() or "-", value.hex() or "-"))
        if self.flags[name] & DUPSORT:
            self.model[name].setdefault(key, set()).add(value)
        else:
            self.model[name][key] = value

    def delete(self, name, key, value=None):
        if value is None:
            self.lines.append("del %s %s" % (name, key.hex() or "-"))
            del self.model[name][key]
        else:
            self.lines.append("del %s %s %s" % (name, key.hex() or "-", value.hex()))
            self.model[name][key].remove(value)
            if not self.model[name][key]:
                del self.model[name][key]

    def commit(self):
        self.lines.append("commit")
        state = []
        for name in sorted(self.model):
            rows = []
            for key in sorted(self.model[name]):
                if self.flags[name] & DUPSORT:
                    for value in sorted(self.model[name][key]):
                        rows.append((key, value))
                else:
                    rows.append((key, self.model[name][key]))
            state.append((name, self.flags[name], rows))
        self.states.append(state)


def storage_value(index):
    return rnd(b"slot", index, 32) + rnd(b"word", index, 32)[32 - (index * 5) % 33:]


def build_script():
    s = Script()
    s.table("plain", 0)
    s.table("dups", DUPSORT)
    s.table("fixed", DUPSORT | DUPFIXED)
    s.table("empty", 0)
    plain_keys = [rnd(b"plain", i, 32) for i in range(400)]
    for i, key in enumerate(plain_keys):
        s.put("plain", key, rnd(b"pv", i, (i * 7) % 45))
    s.put("plain", b"\x00", b"shortest key")
    s.put("plain", b"\xff" * 100, b"longest key")
    s.put("plain", rnd(b"big", 0, 32), rnd(b"bigv", 0, 700))
    s.put("plain", rnd(b"big", 1, 32), rnd(b"bigv", 1, 2100))
    s.put("plain", rnd(b"big", 2, 32), rnd(b"bigv", 2, 5000))
    s.put("plain", rnd(b"big", 3, 32), rnd(b"bigv", 3, PAGE_SIZE - 20))
    s.put("plain", rnd(b"big", 4, 32), rnd(b"bigv", 4, PAGE_SIZE - 19))
    dup_keys = [rnd(b"dups", i, 32) for i in range(60)]
    serial = 0
    for i, key in enumerate(dup_keys):
        count = 1 if i == 0 else 3 if i == 1 else 250 if i == 2 else (i % 5) + 1
        for _ in range(count):
            s.put("dups", key, storage_value(serial))
            serial += 1
    fixed_keys = [rnd(b"fixed", i, 20) for i in range(20)]
    for i, key in enumerate(fixed_keys):
        count = 1 if i == 0 else 4 if i == 1 else 400 if i == 2 else 2
        for j in range(count):
            s.put("fixed", key, rnd(b"fv%d" % i, j, 8))
    s.commit()
    for i in range(0, 150, 3):
        s.delete("plain", plain_keys[i])
    s.put("plain", rnd(b"big", 1, 32), b"shrunk")
    s.put("plain", rnd(b"big", 5, 32), rnd(b"bigv", 5, 3000))
    big = sorted(s.model["dups"][dup_keys[2]])
    for value in big[10:60]:
        s.delete("dups", dup_keys[2], value)
    s.delete("dups", dup_keys[7])
    for _ in range(40):
        s.put("dups", dup_keys[1], storage_value(serial))
        serial += 1
    wide = sorted(s.model["fixed"][fixed_keys[2]])
    for value in wide[:100]:
        s.delete("fixed", fixed_keys[2], value)
    s.commit()
    for i in range(400, 440):
        s.put("plain", rnd(b"plain", i, 32), rnd(b"pv", i, (i * 7) % 45))
    s.delete("plain", rnd(b"big", 0, 32))
    s.put("dups", rnd(b"dups", 60, 32), storage_value(serial))
    s.delete("dups", dup_keys[0])
    s.put("fixed", fixed_keys[0], rnd(b"late", 0, 8))
    s.commit()
    return s


def run_libmdbx(script):
    with tempfile.TemporaryDirectory() as work:
        tool = os.path.join(work, "mkdb")
        subprocess.run(
            ["cc", "-O1", "-w", "-DNDEBUG", '-DMDBX_BUILD_FLAGS="fixture"', "-I", MDBX_SRC,
             os.path.join(HERE, "mkdb.c"), os.path.join(MDBX_SRC, "mdbx.c"), "-o", tool, "-lpthread", "-lm"],
            check=True)
        commands = os.path.join(work, "commands.txt")
        with open(commands, "w") as handle:
            handle.write("\n".join(script.lines) + "\n")
        database = os.path.join(work, "fixture.mdbx")
        done = subprocess.run([tool, str(PAGE_SIZE), commands, database], check=True, capture_output=True)
        txnids = [int(line) for line in done.stdout.split()]
        with open(database, "rb") as handle:
            data = handle.read()
    used = 0
    for meta in range(3):
        at = meta * PAGE_SIZE + 20 + 36
        used = max(used, int.from_bytes(data[at:at + 4], "little"))
    return data[:used * PAGE_SIZE], txnids


def bits(fields):
    value = 0
    shift = 0
    for width, field in fields:
        assert 0 <= field < (1 << width)
        value |= field << shift
        shift += width
    return value.to_bytes((shift + 7) // 8, "little")


def trimmed(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def varuint(value):
    out = b""
    while value >= 0x80:
        out += bytes([(value & 0x7F) | 0x80])
        value >>= 7
    return out + bytes([value])


def option_uint(value):
    if value is None:
        return b""
    body = trimmed(value)
    return varuint(len(body)) + body


def encode_account(nonce, balance, code_hash, extension=b""):
    n = trimmed(nonce)
    b = trimmed(balance)
    out = bits([(4, len(n)), (6, len(b)), (1, 0 if code_hash is None else 1)]) + n + b + (code_hash or b"")
    if extension:
        out += len(extension).to_bytes(2, "big") + extension
    return out


def encode_storage(slot, value):
    return slot + trimmed(value)


def encode_bytecode_analyzed(code):
    padded = code + b"\x00"
    last_push = 0
    at = 0
    while at < len(code):
        op = code[at]
        if 0x60 <= op <= 0x7F:
            last_push = at + (op - 0x5F)
            at += op - 0x5F
        at += 1
    if last_push >= len(code):
        padded = code + b"\x00" * (last_push - len(code) + 2)
    table = bytearray((len(padded) + 7) // 8)
    at = 0
    while at < len(padded):
        op = padded[at]
        if op == 0x5B:
            table[at // 8] |= 1 << (at % 8)
        if 0x60 <= op <= 0x7F:
            at += op - 0x5F
        at += 1
    return len(padded).to_bytes(4, "big") + padded + b"\x02" + len(code).to_bytes(8, "big") + bytes(table)


def encode_bytecode_plain(code, kind):
    return len(code).to_bytes(4, "big") + code + bytes([kind])


def encode_stage(block_number, unit):
    n = trimmed(block_number)
    out = bits([(4, len(n)), (1, 0 if unit is None else 1)]) + n
    if unit is not None:
        out += varuint(len(unit)) + unit
    return out


def encode_header(h):
    extension = None
    if h["requests_hash"] is not None or h["block_access_list_hash"] is not None or h["slot_number"] is not None:
        extension = bits([(1, int(h["requests_hash"] is not None)), (1, int(h["block_access_list_hash"] is not None)),
                          (1, int(h["slot_number"] is not None)), (5, 0)])
        extension += (h["requests_hash"] or b"") + (h["block_access_list_hash"] or b"") + option_uint(h["slot_number"])
    difficulty = trimmed(h["difficulty"])
    number = trimmed(h["number"])
    gas_limit = trimmed(h["gas_limit"])
    gas_used = trimmed(h["gas_used"])
    timestamp = trimmed(h["timestamp"])
    nonce = trimmed(h["nonce"])
    flags = bits([
        (1, int(h["withdrawals_root"] is not None)), (6, len(difficulty)), (4, len(number)), (4, len(gas_limit)),
        (4, len(gas_used)), (4, len(timestamp)), (4, len(nonce)), (1, int(h["base_fee_per_gas"] is not None)),
        (1, int(h["blob_gas_used"] is not None)), (1, int(h["excess_blob_gas"] is not None)),
        (1, int(h["parent_beacon_block_root"] is not None)), (1, int(extension is not None))])
    out = flags + h["parent_hash"] + h["ommers_hash"] + h["beneficiary"] + h["state_root"]
    out += h["transactions_root"] + h["receipts_root"] + (h["withdrawals_root"] or b"") + h["logs_bloom"]
    out += difficulty + number + gas_limit + gas_used + timestamp + h["mix_hash"] + nonce
    out += option_uint(h["base_fee_per_gas"]) + option_uint(h["blob_gas_used"]) + option_uint(h["excess_blob_gas"])
    out += h["parent_beacon_block_root"] or b""
    if extension is not None:
        out += varuint(len(extension)) + extension
    return out + h["extra_data"]


EMPTY_OMMERS = bytes.fromhex("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")


def holesky():
    text = open(os.path.join(RETH_CODECS_SRC, "src", "alloy", "header.rs")).read()
    body = text[text.index("const HOLESKY_BLOCK: Header = Header {"):]
    body = body[:body.index("};")]

    def hexfield(name):
        found = re.search(name + r': (Some\()?\w+!\("(?:0x)?([0-9a-f]*)"\)', body)
        return bytes.fromhex(found.group(2))

    def number(name):
        found = re.search(name + r": (Some\()?(0x[0-9a-f]+|\d+)", body)
        return int(found.group(2), 0)

    assert "ommers_hash: EMPTY_OMMER_ROOT_HASH" in body and "difficulty: U256::ZERO" in body
    assert "extra_fields: None" in body
    header = {
        "parent_hash": hexfield("parent_hash"), "ommers_hash": EMPTY_OMMERS, "beneficiary": hexfield("beneficiary"),
        "state_root": hexfield("state_root"), "transactions_root": hexfield("transactions_root"),
        "receipts_root": hexfield("receipts_root"), "withdrawals_root": hexfield("withdrawals_root"),
        "logs_bloom": hexfield("logs_bloom"), "difficulty": 0, "number": number("number"),
        "gas_limit": number("gas_limit"), "gas_used": number("gas_used"), "timestamp": number("timestamp"),
        "mix_hash": hexfield("mix_hash"), "nonce": number("nonce"), "base_fee_per_gas": number("base_fee_per_gas"),
        "blob_gas_used": number("blob_gas_used"), "excess_blob_gas": number("excess_blob_gas"),
        "parent_beacon_block_root": hexfield("parent_beacon_block_root"), "requests_hash": None,
        "block_access_list_hash": None, "slot_number": None, "extra_data": hexfield("extra_data"),
    }
    raw = bytes.fromhex(re.search(r'holesky_header_bytes = hex!\("([0-9a-f]+)"\)', text).group(1))
    assert encode_header(header) == raw
    return raw, header


CAPTURED_ACCOUNTS = [
    ("a0043aae63edd44d916d0e958a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c",
     0, 0x3aae63edd44d916d0e95, "8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"),
    ("00041f958654ab06a152993e7a0ae7b6dbb0d4b19265cc9337b8789fe1353bd9dc35",
     0, 0, "1f958654ab06a152993e7a0ae7b6dbb0d4b19265cc9337b8789fe1353bd9dc35"),
    ("8000402b9491f63c06fc", 0, 0x402b9491f63c06fc, None),
    ("71040122d1a2c0d26ed3a6705a10bb756b5dea144591118be77d7af0c3eee3bf2dfe2583dcb0364fefab",
     1, 0x22d1a2c0d26ed3, "a6705a10bb756b5dea144591118be77d7af0c3eee3bf2dfe2583dcb0364fefab"),
]

CAPTURED_STORAGE = [
    ("290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e5633abd6f64a422225e61e435bae41db12096106df7",
     0x3abd6f64a422225e61e435bae41db12096106df7),
    ("0175b7a638427703f0dbe7bb9bbf987a2551717b34e79f33b5b1008d1fa01db90eb84ed0fc9ba8", 0xeb84ed0fc9ba8),
    ("0ea686190c83a18488e58244036a42dcae72de1d31d96b92e8013ad41314002501", 1),
]

CAPTURED_BYTECODES = [
    ("00003af591367b3422fbf67e9bf9059eeef0c92c814abe6ab00da02f3697b87c",
     "00000006608b604d520002000000000000000500", "608b604d52"),
    ("0002f7d04c66dd54ce5bd6e3a214c665684d269feba7dc3bcbc6b3e05953af58",
     "0000002e363d3d373d3d3d363d7309b592ac1d45b6b6a30cfc548023b3bed89ed85c5af43d82803e903d91602b57fd5bf3"
     "0002000000000000002d000000000008",
     "363d3d373d3d3d363d7309b592ac1d45b6b6a30cfc548023b3bed89ed85c5af43d82803e903d91602b57fd5bf3"),
    ("00040be6c835ae7c4fc2f855d4077cbabf7625eb3cec6de51485ff9031f50e9e",
     "0000003500453dad82aa47471853ac0f824d33374d5b81fec078021e362d14d05c42b84890c2c089040cc503049a65f6bedc13b9dd"
     "528cf80002000000000000003400000200000000",
     "00453dad82aa47471853ac0f824d33374d5b81fec078021e362d14d05c42b84890c2c089040cc503049a65f6bedc13b9dd528cf8"),
]

CAPTURED_STAGES = [
    ("14044ca55b190344044c8682044ca55b77059b3eef1ae86a059b3eef1ae86a", 72131931,
     "0344044c8682044ca55b77059b3eef1ae86a059b3eef1ae86a"),
    ("04044a7d90", 71990672, None),
    ("14044a7d900c0255019e28f51b022fc7fb32", 71990672, "0255019e28f51b022fc7fb32"),
]

CAPTURED_HEADER_NUMBERS = [
    ("000000382bbbf3b86caa0a455096e38eeee34504e7c79a6f04229ec7ebfadf0b", "7b15830300000000", 0x383157b),
]


def check_captured_with_rpc():
    if not RPC:
        sys.stderr.write("warning: SW_BASE_RPC is not set, captured vectors not re-checked\n")
        return

    def call(method, params):
        request = urllib.request.Request(
            RPC, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            {"content-type": "application/json"})
        return json.load(urllib.request.urlopen(request, timeout=10))["result"]

    try:
        for key, _, code in CAPTURED_BYTECODES:
            assert call("web3_sha3", ["0x" + code]) == "0x" + key, key
        for block_hash, _, number in CAPTURED_HEADER_NUMBERS:
            assert call("eth_getBlockByNumber", [hex(number), False])["hash"] == "0x" + block_hash
    except OSError as error:
        sys.stderr.write("warning: RPC unreachable, captured vectors not re-checked: %s\n" % error)


def q(data):
    return '"%s"' % data.hex()


def opt_hex(value):
    return '""' if value is None else q(value)


def opt_int(value):
    return "None" if value is None else "Some(%d)" % value


def word(value):
    return q(value.to_bytes(32, "big"))


def main():
    script = build_script()
    database, txnids = run_libmdbx(script)
    assert len(txnids) == len(script.states)
    check_captured_with_rpc()
    out = []
    out.append("pub const FIXTURE_PAGE_SIZE: usize = %d;" % PAGE_SIZE)
    out.append("")
    out.append("pub const FIXTURE_PAGES: &[&str] = &[")
    for at in range(0, len(database), PAGE_SIZE):
        out.append("    %s," % q(database[at:at + PAGE_SIZE]))
    out.append("];")
    out.append("")
    out.append("pub const STATES: &[(u64, &[(&str, u16, &[(&[u8], &[u8])])])] = &[")
    for txnid, state in list(zip(txnids, script.states))[-2:]:
        out.append("    (%d, &[" % txnid)
        for name, flags, rows in state:
            out.append('        ("%s", %d, &[' % (name, flags))
            for key, value in rows:
                out.append("            (b%s, b%s)," % (q(key), q(value)))
            out.append("        ]),")
        out.append("    ]),")
    out.append("];")
    out.append("")

    accounts = []
    for raw, nonce, balance, code_hash in CAPTURED_ACCOUNTS:
        code_hash = None if code_hash is None else bytes.fromhex(code_hash)
        assert encode_account(nonce, balance, code_hash).hex() == raw
        accounts.append((bytes.fromhex(raw), nonce, balance, code_hash, b""))
    hash_a = rnd(b"codehash", 0, 32)
    for nonce, balance, code_hash, extension in [
        (0, 0, None, b""), (1, 0, None, b""), (0xFF, 0xFF, None, b""), (0x100, 0x100, hash_a, b""),
        (2**64 - 1, 2**256 - 1, hash_a, b""), (2**56, 2**248, None, b""), (2**56 - 1, 2**248 - 1, hash_a, b""),
        (7, 10**18, None, b"\x01"), (7, 10**18, hash_a, rnd(b"ext", 0, 300)), (0, 0, None, rnd(b"ext", 1, 40)),
    ]:
        accounts.append((encode_account(nonce, balance, code_hash, extension), nonce, balance, code_hash, extension))
    out.append("pub const ACCOUNTS: &[(&str, u64, &str, &str, &str)] = &[")
    for raw, nonce, balance, code_hash, extension in accounts:
        out.append("    (%s, %d, %s, %s, %s)," % (q(raw), nonce, word(balance), opt_hex(code_hash), q(extension)))
    out.append("];")
    full = encode_account(2**64 - 1, 2**256 - 1, hash_a)
    bad_accounts = [
        b"", b"\x00", full[:-1], full[:40], full[:5],
        bits([(4, 9), (6, 0), (1, 0), (5, 0)]) + b"\x01" * 9,
        bits([(4, 0), (6, 33), (1, 0), (5, 0)]) + b"\x01" * 33,
        bits([(4, 0), (6, 0), (1, 0), (5, 1)]),
        encode_account(1, 1, None) + b"\x00",
        encode_account(1, 1, None) + b"\x00\x00",
        encode_account(1, 1, None) + b"\x00\x02\xaa",
        encode_account(1, 1, None) + b"\x00\x01\xaa\xbb",
    ]
    out.append("")
    out.append("pub const BAD_ACCOUNTS: &[&str] = &[%s];" % ", ".join(q(b) for b in bad_accounts))
    out.append("")

    storage = []
    for raw, value in CAPTURED_STORAGE:
        raw = bytes.fromhex(raw)
        assert encode_storage(raw[:32], value) == raw
        storage.append((raw, raw[:32], value))
    for index, value in enumerate([0, 1, 0xFF, 0x100, 2**255, 2**256 - 1, 2**248 - 1]):
        slot = rnd(b"slotkey", index, 32)
        storage.append((encode_storage(slot, value), slot, value))
    out.append("pub const STORAGE: &[(&str, &str, &str)] = &[")
    for raw, slot, value in storage:
        out.append("    (%s, %s, %s)," % (q(raw), q(slot), word(value)))
    out.append("];")
    bad_storage = [b"", rnd(b"slotkey", 0, 31), rnd(b"slotkey", 0, 32) + b"\x01" * 33]
    out.append("")
    out.append("pub const BAD_STORAGE: &[&str] = &[%s];" % ", ".join(q(b) for b in bad_storage))
    out.append("")

    bytecodes = []
    for _, raw, code in CAPTURED_BYTECODES:
        assert encode_bytecode_analyzed(bytes.fromhex(code)).hex() == raw, raw
        bytecodes.append((bytes.fromhex(raw), 2, bytes.fromhex(code)))
    delegation = bytes.fromhex("ef0100") + rnd(b"delegate", 0, 20)
    for code in [b"\x00", bytes.fromhex("5b60005b"), bytes.fromhex("7f") + b"\x5b" * 10, rnd(b"code", 0, 1000)]:
        bytecodes.append((encode_bytecode_analyzed(code), 2, code))
    bytecodes.append((encode_bytecode_plain(delegation, 4), 4, delegation))
    bytecodes.append((encode_bytecode_plain(b"\x60\x00", 0), 0, b"\x60\x00"))
    bytecodes.append((encode_bytecode_plain(b"", 0), 0, b""))
    out.append("pub const BYTECODES: &[(&str, u8, &str)] = &[")
    for raw, kind, code in bytecodes:
        out.append("    (%s, %d, %s)," % (q(raw), kind, q(code)))
    out.append("];")
    sample = encode_bytecode_analyzed(bytes.fromhex("5b60005b"))
    bad_bytecodes = [
        b"", b"\x00\x00\x00", b"\x00\x00\x00\x00", sample[:6], sample[:-2][:4 + 5 + 1 + 7],
        encode_bytecode_plain(b"\x60\x00", 1), encode_bytecode_plain(b"\x60\x00", 3),
        encode_bytecode_plain(b"\x60\x00", 5), encode_bytecode_plain(b"\x60\x00", 0) + b"\x00",
        b"\xff\xff\xff\xff\x00\x00",
        (2).to_bytes(4, "big") + b"\x60\x00" + b"\x02" + (3).to_bytes(8, "big") + b"\x00",
    ]
    out.append("")
    out.append("pub const BAD_BYTECODES: &[&str] = &[%s];" % ", ".join(q(b) for b in bad_bytecodes))
    out.append("")

    stages = []
    for raw, block_number, unit in CAPTURED_STAGES:
        unit = None if unit is None else bytes.fromhex(unit)
        assert encode_stage(block_number, unit).hex() == raw
        stages.append((bytes.fromhex(raw), block_number, unit))
    for block_number, unit in [(0, None), (0, b""), (2**64 - 1, rnd(b"unit", 0, 200)), (255, b"\x07")]:
        stages.append((encode_stage(block_number, unit), block_number, unit))
    out.append("pub const STAGES: &[(&str, u64, bool, &str)] = &[")
    for raw, block_number, unit in stages:
        out.append("    (%s, %d, %s, %s)," % (q(raw), block_number, "false" if unit is None else "true", q(unit or b"")))
    out.append("];")
    bad_stages = [b"", b"\x01", b"\x09" + b"\x01" * 9, b"\x20", b"\x10", b"\x10\x05\x01", b"\x00\x00",
                  b"\x10" + b"\xff" * 10]
    out.append("")
    out.append("pub const BAD_STAGES: &[&str] = &[%s];" % ", ".join(q(b) for b in bad_stages))
    out.append("")

    out.append("pub const HEADER_NUMBERS: &[(&str, u64)] = &[")
    for _, raw, number in CAPTURED_HEADER_NUMBERS:
        assert number.to_bytes(8, "little").hex() == raw
        out.append('    ("%s", %d),' % (raw, number))
    out.append("];")
    out.append("")

    holesky_raw, holesky_header = holesky()
    headers = [(holesky_raw, holesky_header)]
    variant = dict(holesky_header)
    variant.update({
        "withdrawals_root": None, "difficulty": 2**256 - 1, "number": 2**64 - 1, "gas_limit": 0, "gas_used": 2**56,
        "nonce": 0x0102030405060708, "base_fee_per_gas": None, "blob_gas_used": 2**64 - 1, "excess_blob_gas": None,
        "parent_beacon_block_root": None, "requests_hash": rnd(b"requests", 0, 32), "slot_number": 0,
        "extra_data": b"",
    })
    headers.append((encode_header(variant), variant))
    variant = dict(holesky_header)
    variant.update({
        "requests_hash": rnd(b"requests", 1, 32), "block_access_list_hash": rnd(b"bal", 1, 32),
        "slot_number": 2**40 + 5, "base_fee_per_gas": 0, "extra_data": rnd(b"extra", 0, 32),
    })
    headers.append((encode_header(variant), variant))
    variant = dict(holesky_header)
    variant.update({"block_access_list_hash": rnd(b"bal", 2, 32)})
    headers.append((encode_header(variant), variant))
    out.append("pub struct HeaderCase {")
    out.append("    pub raw: &'static str,")
    out.append("    pub words: [&'static str; 10],")
    out.append("    pub beneficiary: &'static str,")
    out.append("    pub logs_bloom: &'static str,")
    out.append("    pub difficulty: &'static str,")
    out.append("    pub numbers: [u64; 5],")
    out.append("    pub optional_numbers: [Option<u64>; 4],")
    out.append("    pub extra_data: &'static str,")
    out.append("}")
    out.append("")
    out.append("pub const HEADERS: &[HeaderCase] = &[")
    word_names = ["parent_hash", "ommers_hash", "state_root", "transactions_root", "receipts_root", "mix_hash",
                  "withdrawals_root", "parent_beacon_block_root", "requests_hash", "block_access_list_hash"]
    for raw, h in headers:
        out.append("    HeaderCase {")
        out.append("        raw: %s," % q(raw))
        out.append("        words: [%s]," % ", ".join(opt_hex(h[name]) for name in word_names))
        out.append("        beneficiary: %s," % q(h["beneficiary"]))
        out.append("        logs_bloom: %s," % q(h["logs_bloom"]))
        out.append("        difficulty: %s," % word(h["difficulty"]))
        out.append("        numbers: [%d, %d, %d, %d, %d]," % (
            h["number"], h["gas_limit"], h["gas_used"], h["timestamp"], h["nonce"]))
        out.append("        optional_numbers: [%s, %s, %s, %s]," % (
            opt_int(h["base_fee_per_gas"]), opt_int(h["blob_gas_used"]), opt_int(h["excess_blob_gas"]),
            opt_int(h["slot_number"])))
        out.append("        extra_data: %s," % q(h["extra_data"]))
        out.append("    },")
    out.append("];")
    out.append("")
    with open(OUT, "w") as handle:
        handle.write("\n".join(out))
    sys.stderr.write("fixture %d bytes, txnids %s\n" % (len(database), txnids))


main()
