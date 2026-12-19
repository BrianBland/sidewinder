import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import oracle

SOURCES = {
    "eip778": "https://eips.ethereum.org/EIPS/eip-778 section Test Vectors",
    "base_consensus_bootnodes": "base/base crates/common/chains/src/config.rs MAINNET.bootnodes.consensus at 9b2ddd64",
}

EIP778_TEXT = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8"
EIP778_SECRET = "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291"
EIP778_NODE_ID = "a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7"

BASE_CONSENSUS_BOOTNODES = [
    "enr:-J24QNz9lbrKbN4iSmmjtnr7SjUMk4zB7f1krHZcTZx-JRKZd0kA2gjufUROD6T3sOWDVDnFJRvqBBo62zuF-hYCohOGAYiOoEyEgmlkgnY0gmlwhAPniryHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQKNVFlCxh_B-716tTs-h1vMzZkSs1FTu_OYTNjgufplG4N0Y3CCJAaDdWRwgiQG",
    "enr:-J24QH-f1wt99sfpHy4c0QJM-NfmsIfmlLAMMcgZCUEgKG_BBYFc6FwYgaMJMQN5dsRBJApIok0jFn-9CS842lGpLmqGAYiOoDRAgmlkgnY0gmlwhLhIgb2Hb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJ9FTIv8B9myn1MWaC_2lJ-sMoeCDkusCsk4BYHjjCq04N0Y3CCJAaDdWRwgiQG",
    "enr:-J24QDXyyxvQYsd0yfsN0cRr1lZ1N11zGTplMNlW4xNEc7LkPXh0NAJ9iSOVdRO95GPYAIc6xmyoCCG6_0JxdL3a0zaGAYiOoAjFgmlkgnY0gmlwhAPckbGHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJwoS7tzwxqXSyFL7g0JM-KWVbgvjfB8JA__T7yY_cYboN0Y3CCJAaDdWRwgiQG",
    "enr:-J24QHmGyBwUZXIcsGYMaUqGGSl4CFdx9Tozu-vQCn5bHIQbR7On7dZbU61vYvfrJr30t0iahSqhc64J46MnUO2JvQaGAYiOoCKKgmlkgnY0gmlwhAPnCzSHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQINc4fSijfbNIiGhcgvwjsjxVFJHUstK9L1T8OTKUjgloN0Y3CCJAaDdWRwgiQG",
    "enr:-J24QG3ypT4xSu0gjb5PABCmVxZqBjVw9ca7pvsI8jl4KATYAnxBmfkaIuEqy9sKvDHKuNCsy57WwK9wTt2aQgcaDDyGAYiOoGAXgmlkgnY0gmlwhDbGmZaHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQIeAK_--tcLEiu7HvoUlbV52MspE0uCocsx1f_rYvRenIN0Y3CCJAaDdWRwgiQG",
]

rng = random.Random(0x778)


def parse(text):
    assert text.startswith("enr:")
    raw = oracle.base64url_decode(text[4:])
    items = oracle.rlp_decode(raw)
    signature, sequence = items[0], int.from_bytes(items[1], "big")
    pairs = [(items[i], items[i + 1]) for i in range(2, len(items), 2)]
    content = oracle.rlp([oracle.Raw(oracle.rlp(item)) if isinstance(item, bytes) else item for item in items[1:]])
    digest = oracle.keccak256(content)
    compressed = dict(pairs)[b"secp256k1"]
    public = oracle.decompress(compressed)
    assert public in (oracle.recover(digest, signature, 0), oracle.recover(digest, signature, 1))
    return raw, sequence, pairs, public


def build(secret, sequence, pairs):
    public = oracle.pubkey(secret)
    full = dict(pairs)
    full[b"id"] = b"v4"
    full[b"secp256k1"] = oracle.compress(public)
    content = [sequence]
    for key in sorted(full):
        content += [key, full[key]]
    signature, _ = oracle.sign(secret, oracle.keccak256(oracle.rlp(content)))
    return oracle.rlp([signature] + content)



def main():
    out = []
    raw, sequence, pairs, public = parse(EIP778_TEXT)
    assert oracle.keccak256(public).hex() == EIP778_NODE_ID
    assert oracle.pubkey(bytes.fromhex(EIP778_SECRET)) == public
    assert sequence == 1
    out.append(oracle.rust_str("EIP778_TEXT", EIP778_TEXT))
    out.append(oracle.rust_hex("EIP778_RAW", raw))
    out.append(oracle.rust_str("EIP778_SECRET", EIP778_SECRET))
    out.append(oracle.rust_str("EIP778_NODE_ID", EIP778_NODE_ID))
    out.append(oracle.rust_hex("EIP778_PUBLIC_KEY", public))
    out.append(oracle.rust_hex("EIP778_IP", dict(pairs)[b"ip"]))
    out.append("pub const EIP778_UDP: u16 = %d;\n" % int.from_bytes(dict(pairs)[b"udp"], "big"))

    rows = []
    for text in BASE_CONSENSUS_BOOTNODES:
        raw, sequence, pairs, public = parse(text)
        fields = dict(pairs)
        rows.append(
            '    ("%s", "%s", %d, "%s", %d, %d, "%s"),\n'
            % (
                text,
                oracle.keccak256(public).hex(),
                sequence,
                fields[b"ip"].hex(),
                int.from_bytes(fields[b"tcp"], "big"),
                int.from_bytes(fields[b"udp"], "big"),
                oracle.rlp(fields[b"opstack"]).hex(),
            )
        )
    out.append(
        "pub const BASE_BOOTNODES: &[(&str, &str, u64, &str, u16, u16, &str)] = &[\n%s];\n" % "".join(rows)
    )

    rows = []
    for case in range(12):
        secret = rng.randbytes(32)
        sequence = rng.choice([0, 1, 127, 128, 2**32, 2**64 - 1, rng.getrandbits(40)])
        pairs = {}
        if case % 2 == 0:
            pairs[b"ip"] = rng.randbytes(4)
        if case % 3 == 0:
            pairs[b"ip6"] = rng.randbytes(16)
        if case % 4 != 3:
            pairs[b"tcp"] = rng.choice([1, 127, 128, 30303, 65535])
        if case % 5 != 4:
            pairs[b"udp"] = rng.choice([1, 127, 128, 30303, 65535])
        fork_hash, fork_next = rng.randbytes(4), rng.choice([0, 1, 1764691201, 2**64 - 1])
        if case % 2 == 1:
            pairs[b"eth"] = [[fork_hash, fork_next]]
        if case == 7:
            pairs[b"zz"] = rng.randbytes(20)
            pairs[b"a"] = b""
        raw = build(secret, sequence, pairs)
        assert len(raw) <= 300
        extra = "".join(
            '("%s", "%s"), ' % (key.hex(), oracle.rlp(pairs[key]).hex()) for key in pairs
        )
        rows.append(
            '    ("%s", %d, &[%s], "%s", "%s", %s, %d),\n'
            % (
                secret.hex(),
                sequence,
                extra,
                raw.hex(),
                oracle.keccak256(oracle.pubkey(secret)).hex(),
                '"%s"' % fork_hash.hex() if b"eth" in pairs else '""',
                fork_next if b"eth" in pairs else 0,
            )
        )
    out.append(
        "pub const SIGNED: &[(&str, u64, &[(&str, &str)], &str, &str, &str, u64)] = &[\n%s];\n" % "".join(rows)
    )

    secret = rng.randbytes(32)
    good = build(secret, 5, {b"ip": bytes([10, 0, 0, 1]), b"udp": 30303})
    items = oracle.rlp_decode(good)
    public = oracle.pubkey(secret)
    typed = [items[0], 5, b"id", b"v4", b"ip", items[5], b"secp256k1", items[7], b"udp", 30303]
    assert oracle.rlp(typed) == good

    def resign(content):
        signature, _ = oracle.sign(secret, oracle.keccak256(oracle.rlp(content)))
        return oracle.rlp([signature] + content)

    flipped = bytearray(good)
    flipped[10] ^= 1
    other_signature, _ = oracle.sign(rng.randbytes(32), oracle.keccak256(oracle.rlp(typed[1:])))
    bad = [
        ("InvalidSignature", bytes(flipped)),
        ("InvalidSignature", oracle.rlp([other_signature] + typed[1:])),
        ("InvalidSignature", oracle.rlp(typed[:5] + [bytes([10, 0, 0, 2])] + typed[6:])),
        ("KeysNotSorted", resign([5, b"ip", items[5], b"id", b"v4", b"secp256k1", items[7]])),
        ("KeysNotSorted", resign([5, b"id", b"v4", b"id", b"v4", b"secp256k1", items[7]])),
        ("KeyWithoutValue", resign([5, b"id", b"v4", b"secp256k1"])),
        ("SignatureLength", oracle.rlp([items[0][:63]] + typed[1:])),
        ("SignatureLength", oracle.rlp([items[0] + b"\x00"] + typed[1:])),
        ("MissingSignature", oracle.rlp([])),
        ("MissingSequence", oracle.rlp([items[0]])),
        ("UnknownIdentityScheme", resign([5, b"id", b"v5", b"secp256k1", items[7]])),
        ("UnknownIdentityScheme", resign([5, b"secp256k1", items[7]])),
        ("MissingPublicKey", resign([5, b"id", b"v4"])),
        ("InvalidPublicKey", resign([5, b"id", b"v4", b"secp256k1", items[7][:32]])),
        ("InvalidPublicKey", resign([5, b"id", b"v4", b"secp256k1", b"\x04" + items[7][1:]])),
        ("TooLarge", resign([5, b"id", b"v4", b"pad", bytes(200), b"secp256k1", items[7]])),
        ("Rlp", good + b"\x00"),
        ("Rlp", good[:-1]),
        ("Rlp", oracle.rlp(items[0])),
        ("Rlp", oracle.rlp([items[0], b"\x00\x05"] + typed[2:])),
        ("Rlp", oracle.rlp([items[0], 5, [b"id"], b"v4"])),
    ]
    assert len(bad[15][1]) > 300
    out.append(oracle.rust_hex("MUTATION_BASE", good))
    out.append(oracle.rust_hex("MUTATION_BASE_NODE_ID", oracle.keccak256(public)))
    rows = "".join('    ("%s", "%s"),\n' % (name, data.hex()) for name, data in bad)
    out.append("pub const REJECTED: &[(&str, &str)] = &[\n%s];\n" % rows)

    rows = []
    for length in list(range(0, 10)) + [31, 32, 33, 299, 300]:
        data = rng.randbytes(length)
        rows.append('    ("%s", "%s"),\n' % (data.hex(), oracle.base64url(data)))
    out.append("pub const BASE64: &[(&str, &str)] = &[\n%s];\n" % "".join(rows))
    bad_text = ["A", "AAAAA", "AB==", "A+BC", "A/BC", "AA A", "AB", "AAB"]
    assert oracle.base64url_decode("AA") == b"\x00" and oracle.base64url_decode("AAA") == b"\x00\x00"
    out.append("pub const BASE64_REJECTED: &[&str] = &[%s];\n" % ", ".join('"%s"' % t for t in bad_text))

    with open(os.path.join(os.path.dirname(HERE), "src", "vectors.rs"), "w") as handle:
        handle.write("".join(out))


main()
