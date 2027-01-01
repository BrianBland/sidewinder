import gzip
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "fixtures", "reth")
BLOCK = 1234567
LARGE_ACCOUNT = 5
LARGE_SLOTS = 15000
SLOTS = [0, 1, 3, 20, 70]


def load(crate):
    spec = importlib.util.spec_from_file_location("%s_vectors" % crate, os.path.join(ROOT, "crates", crate, "vectors", "gen.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    os.environ.setdefault("SW_BASE_RPC", "unused")
    types, mdbx = load("types"), load("mdbx")
    mdbx.PAGE_SIZE = 4096
    script = mdbx.Script()
    for table, flags in (("HashedAccounts", 0), ("HashedStorages", mdbx.DUPSORT), ("Bytecodes", 0), ("StageCheckpoints", 0)):
        script.table(table, flags)
    codes = [mdbx.rnd(b"code", index, length) for index, length in enumerate([1, 40, 900, 5000, 24576])]
    for code in codes:
        value = mdbx.encode_bytecode_plain(code, 0) if len(code) == 40 else mdbx.encode_bytecode_analyzed(code)
        script.put("Bytecodes", types.keccak256(code), value)
    leaves = []
    for index in range(600):
        key = mdbx.rnd(b"account", index, 32)
        nonce, balance = index % 5, index * 10**15
        code_hash = types.keccak256(codes[index % 5]) if index % 7 == 0 else None
        script.put("HashedAccounts", key, mdbx.encode_account(nonce, balance, code_hash))
        slots = []
        for number in range(LARGE_SLOTS if index == LARGE_ACCOUNT else SLOTS[index % 40] if index % 40 < 5 else 0):
            slot = mdbx.rnd(b"slot %d" % index, number, 32)
            kept = 1 if index == LARGE_ACCOUNT else 32 - number % 32
            value = int.from_bytes(mdbx.rnd(b"value %d" % index, number, kept), "big") or 1
            script.put("HashedStorages", key, mdbx.encode_storage(slot, value))
            slots.append((slot, types.rlp(value)))
        leaves.append((key, types.rlp([nonce, balance, types.trie_root(slots), code_hash or types.keccak256(b"")])))
    for stage in (b"AccountHashing", b"StorageHashing"):
        script.put("StageCheckpoints", stage, mdbx.encode_stage(BLOCK, None))
    script.commit()
    database, _ = mdbx.run_libmdbx(script)
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "mdbx.dat.gz"), "wb") as out:
        out.write(gzip.compress(database, 9, mtime=0))
    with open(os.path.join(OUT, "state.json"), "w") as out:
        json.dump({"block": BLOCK, "root": "0x" + types.trie_root(leaves).hex()}, out)
        out.write("\n")


if __name__ == "__main__":
    main()
