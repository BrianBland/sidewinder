"""Runs the blocks of `run.py cases` through the Python specification of Ethereum.

  python -I tools/ethbuild/judge.py EXECUTION_SPECS DIRECTORY [PART PARTS]

EXECUTION_SPECS is a checkout of ethereum/execution-specs; the interpreter needs the packages
that its pyproject.toml names. Each file holds a parent header, the state after it, a
block that the builder made and what it says about the block. The specification must
accept the block, reach its hash and, from Amsterdam on, the same access list.
"""
import importlib
import json
import os
import sys

FORKS = {"Prague": "prague", "Osaka": "bpo2", "Amsterdam": "amsterdam"}


def data(text):
    return bytes.fromhex(text[2:])


def number(text):
    return int(text, 16) if text != "0x" else 0


def judge(case):
    from ethereum import state, state_mpt
    from ethereum.crypto.hash import keccak256
    from ethereum_rlp import rlp
    from ethereum_types.bytes import Bytes, Bytes20, Bytes32
    from ethereum_types.numeric import U64, U256, Uint

    name = FORKS[case["era"]]
    fork = importlib.import_module(f"ethereum.forks.{name}.fork")
    blocks = importlib.import_module(f"ethereum.forks.{name}.blocks")
    world = state_mpt.State()
    for address, account in case["alloc"].items():
        address = Bytes20(data(address))
        code = state_mpt.store_code(world, Bytes(data(account["code"])))
        state_mpt.set_account(world, address, state.Account(Uint(number(account["nonce"])), U256(number(account["balance"])), code))
        for slot, value in account["storage"].items():
            state_mpt.set_storage(world, address, Bytes32(data(slot)), U256(number(value)))
    parent = rlp.decode_to(blocks.Header, data(case["parent"]))
    if state_mpt.state_root(world) != parent.state_root:
        return "the state is not the parent's"
    block = rlp.decode_to(blocks.Block, data(case["block"]))
    if keccak256(rlp.encode(block.header)) != data(case["hash"]):
        return "the header has another hash"
    before = world.get_account_optional(block.header.coinbase)
    chain = fork.BlockChain(blocks=[blocks.Block(parent, (), (), ())], state=world, chain_id=U64(1))
    try:
        fork.state_transition(chain, block)
    except Exception as refusal:
        return f"refused: {type(refusal).__name__} {refusal}"
    after = world.get_account_optional(block.header.coinbase)
    earned = int(after.balance if after else 0) - int(before.balance if before else 0)
    if earned != number(case["value"]):
        return f"the fee recipient got {earned} and not {number(case['value'])}"
    if name == "amsterdam" and keccak256(data(case["list"])) != block.header.block_access_list_hash:
        return "the access list handed out is not the one of the header"
    if hasattr(block.header, "requests_hash"):
        requests = importlib.import_module(f"ethereum.forks.{name}.requests")
        if requests.compute_requests_hash([Bytes(data(one)) for one in case["requests"]]) != block.header.requests_hash:
            return "the requests handed out are not those of the header"
    return None


def main():
    sys.path.insert(0, os.path.join(sys.argv[1], "src"))
    sys.setrecursionlimit(20_000)
    names = sorted(name for name in os.listdir(sys.argv[2]) if name.endswith(".json"))
    part, parts = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (0, 1)
    faults = total = 0
    for name in names[part::parts]:
        with open(os.path.join(sys.argv[2], name)) as file:
            case = json.load(file)
        reason = judge(case)
        total += 1
        if reason:
            faults += 1
            print(f"{name}\t{case['era']}\t{reason}")
    print(f"blocks\t{total}\nfaults\t{faults}")
    sys.exit(1 if faults or not total else 0)


if __name__ == "__main__":
    main()
