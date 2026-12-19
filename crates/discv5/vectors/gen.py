import hashlib
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import reference as ref

SPEC_SOURCE = (
    "ethereum/devp2p discovery/discv5/discv5-wire-test-vectors.md at commit "
    "9a2eb4d5b9f652063eb28e55753fb877a311e07d (sha256 of the file "
    "dbcb81f70bc963cad2d5b28fd7ef99e0c4b4ce4d03497f7c75d63ef752115170); the same packets and primitives appear in "
    "sigp/discv5 src/packet/mod.rs and src/handler/crypto/mod.rs, local copy "
    "~/.cargo/git/checkouts/discv5-71668fb628bb9a3d/7663c00"
)
MESSAGE_SOURCE = "sigp/discv5 src/rpc.rs ref_test_* cases, local copy ~/.cargo/git/checkouts/discv5-71668fb628bb9a3d/7663c00"
ENR_SOURCE = "EIP-778 test vector section (record, private key and node id)"
BASE_SOURCE = "base/base crates/common/chains/src/config.rs, mainnet ChainConfig bootnodes (execution enode URLs, consensus ENRs)"
BASE_PROTOCOL_SOURCE = "base/base crates/execution/node/src/node.rs BASE_V0_PROTOCOL_VERSION = *b\"basev0\""

NODE_A_KEY = "eef77acb6c6a6eebc5b363a475ac583ec7eccdb42b6481424c60f59aa326547f"
NODE_B_KEY = "66fb62bfbd66b9177a138c1e5cddbe4f7c30c343e94e68df8769459cb1cde628"
NODE_A_ID = "aaaa8419e9f49d0083561b48287df592939a8d19947d8c0ef88f2a4856a69fbb"
NODE_B_ID = "bbbb9d047f0488c0b5a93c1c3f2d8bafc7c8ff337024a55434a0d0555de64db9"

SPEC_PING_PACKET = (
    "00000000000000000000000000000000088b3d4342774649325f313964a39e55"
    "ea96c005ad52be8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3"
    "4c4f53245d08dab84102ed931f66d1492acb308fa1c6715b9d139b81acbdcc"
)
SPEC_PING_NONCE = "ffffffffffffffffffffffff"
SPEC_PING_READ_KEY = "00000000000000000000000000000000"
SPEC_PING_REQUEST_ID = "00000001"
SPEC_PING_ENR_SEQ = 2

SPEC_WHOAREYOU_PACKET = (
    "00000000000000000000000000000000088b3d434277464933a1ccc59f5967ad"
    "1d6035f15e528627dde75cd68292f9e6c27d6b66c8100a873fcbaed4e16b8d"
)
SPEC_CHALLENGE_SEQ_0 = (
    "000000000000000000000000000000006469736376350001010102030405060708090a0b0c"
    "00180102030405060708090a0b0c0d0e0f100000000000000000"
)
SPEC_CHALLENGE_SEQ_1 = (
    "000000000000000000000000000000006469736376350001010102030405060708090a0b0c"
    "00180102030405060708090a0b0c0d0e0f100000000000000001"
)
SPEC_REQUEST_NONCE = "0102030405060708090a0b0c"
SPEC_ID_NONCE = "0102030405060708090a0b0c0d0e0f10"

SPEC_EPHEMERAL_KEY = "0288ef00023598499cb6c940146d050d2b1fb914198c327f76aad590bead68b6"
SPEC_EPHEMERAL_PUBKEY = "039a003ba6517b473fa0cd74aefe99dadfdb34627f90fec6362df85803908f53a5"

SPEC_HANDSHAKE_PACKET = (
    "00000000000000000000000000000000088b3d4342774649305f313964a39e55"
    "ea96c005ad521d8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3"
    "4c4f53245d08da4bb252012b2cba3f4f374a90a75cff91f142fa9be3e0a5f3ef"
    "268ccb9065aeecfd67a999e7fdc137e062b2ec4a0eb92947f0d9a74bfbf44dfb"
    "a776b21301f8b65efd5796706adff216ab862a9186875f9494150c4ae06fa4d1"
    "f0396c93f215fa4ef524f1eadf5f0f4126b79336671cbcf7a885b1f8bd2a5d83"
    "9cf8"
)
SPEC_HANDSHAKE_READ_KEY = "4f9fac6de7567d1e3b1241dffe90f662"

SPEC_HANDSHAKE_ENR_PACKET = (
    "00000000000000000000000000000000088b3d4342774649305f313964a39e55"
    "ea96c005ad539c8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3"
    "4c4f53245d08da4bb23698868350aaad22e3ab8dd034f548a1c43cd246be9856"
    "2fafa0a1fa86d8e7a3b95ae78cc2b988ded6a5b59eb83ad58097252188b902b2"
    "1481e30e5e285f19735796706adff216ab862a9186875f9494150c4ae06fa4d1"
    "f0396c93f215fa4ef524e0ed04c3c21e39b1868e1ca8105e585ec17315e755e6"
    "cfc4dd6cb7fd8e1a1f55e49b4b5eb024221482105346f3c82b15fdaae36a3bb1"
    "2a494683b4a3c7f2ae41306252fed84785e2bbff3b022812d0882f06978df84a"
    "80d443972213342d04b9048fc3b1d5fcb1df0f822152eced6da4d3f6df27e70e"
    "4539717307a0208cd208d65093ccab5aa596a34d7511401987662d8cf62b1394"
    "71"
)
SPEC_HANDSHAKE_ENR_READ_KEY = "53b1c075f41876423154e157470c2f48"
SPEC_HANDSHAKE_ENR_RECORD = (
    "enr:-H24QBfhsHORjaMtZAZCx2LA4ngWmOSXH4qzmnd0atrYPwHnb_yHTFkkgIu-fFCJCILCuKASh6CwgxLR1ToX1Rf16ycBgmlkgnY0gmlwhH8AAAGJ"
    "c2VjcDI1NmsxoQMT0UIR4Ch7I2GhYViQqbUhIIBUbQoleuTP-Wz1NJksuQ"
)

SPEC_ECDH_PUBLIC = "039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231"
SPEC_ECDH_SECRET = "fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736"
SPEC_ECDH_SHARED = "033b11a2a1f214567e1537ce5e509ffd9b21373247f2a3ff6841f4976f53165e7e"

SPEC_KDF_EPHEMERAL_KEY = "fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736"
SPEC_KDF_DEST_PUBKEY = "0317931e6e0840220642f230037d285d122bc59063221ef3226b1f403ddc69ca91"
SPEC_KDF_INITIATOR_KEY = "dccc82d81bd610f4f76d3ebe97a40571"
SPEC_KDF_RECIPIENT_KEY = "ac74bb8773749920b0d3a8881c173ec5"

SPEC_SIGN_STATIC_KEY = "fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736"
SPEC_SIGN_EPHEMERAL_PUBKEY = "039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231"
SPEC_ID_SIGNATURE = (
    "94852a1e2318c4e5e9d422c98eaf19d1d90d876b29cd06ca7cb7546d0fff7b48"
    "4fe86c09a064fe72bdbef73ba8e9c34df0cd2b53e9d65528c2c7f336d5dfc6e6"
)

SIGP_PING = ("01", 1, "01c20101")
SIGP_FINDNODE = ("01", [256], "03c501c3820100")
SIGP_PONG = ("01", 1, "7f000001", 5000, "02ca0101847f000001821388")
SIGP_NODES_EMPTY = ("01", 1, [], "04c30101c0")
SIGP_NODES_ONE = (
    "01", 1,
    ["enr:-HW4QCjfjuCfSmIJHxqLYfGKrSz-Pq3G81DVJwd_muvFYJiIOkf0bGtJu7kZVCOPnhSTMneyvR4MRbF3G5TNB4wy2ssBgmlkgnY0iXNlY3AyNTZrMaEDymNMrg1JrLQB2KTGtv6MVbcNEVv0AHacwUAPMljNMTg"],
    "04f87b0101f877f875b84028df8ee09f4a62091f1a8b61f18aad2cfe3eadc6f350d527077f9aebc56098883a47f46c6b49bbb91954238f9e14933277b2bd1e0c45b1771b94cd078c32dacb0182696482763489736563703235366b31a103ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd3138",
)
SIGP_NODES_TWO = (
    "01", 1,
    [
        "enr:-HW4QBzimRxkmT18hMKaAL3IcZF1UcfTMPyi3Q1pxwZZbcZVRI8DC5infUAB_UauARLOJtYTxaagKoGmIjzQxO2qUygBgmlkgnY0iXNlY3AyNTZrMaEDymNMrg1JrLQB2KTGtv6MVbcNEVv0AHacwUAPMljNMTg",
        "enr:-HW4QNfxw543Ypf4HXKXdYxkyzfcxcO-6p9X986WldfVpnVTQX1xlTnWrktEWUbeTZnmgOuAY_KUhbVV1Ft98WoYUBMBgmlkgnY0iXNlY3AyNTZrMaEDDiy3QkHAxPyOgWbxp5oF1bDdlYE6dLCUUp8xfVw50jU",
    ],
    "04f8f20101f8eef875b8401ce2991c64993d7c84c29a00bdc871917551c7d330fca2dd0d69c706596dc655448f030b98a77d4001fd46ae0112ce26d613c5a6a02a81a6223cd0c4edaa53280182696482763489736563703235366b31a103ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd3138f875b840d7f1c39e376297f81d7297758c64cb37dcc5c3beea9f57f7ce9695d7d5a67553417d719539d6ae4b445946de4d99e680eb8063f29485b555d45b7df16a1850130182696482763489736563703235366b31a1030e2cb74241c0c4fc8e8166f1a79a05d5b0dd95813a74b094529f317d5c39d235",
)

EIP778_RECORD = (
    "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJ"
    "c2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8"
)
EIP778_KEY = "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291"
EIP778_NODE_ID = "a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7"

SIGP_HANDSHAKE_RECORD = (
    "enr:-IS4QHXuNmr1vGEGVGDcy_sG2BZ7a3A7mbKS812BK_9rToQiF1Lfknsi5o0xKLnGJbTzBssJCzMcIj8SOiu1O9dnfZEBgmlkgnY0gmlwhH8AAAGJ"
    "c2VjcDI1NmsxoQMT0UIR4Ch7I2GhYViQqbUhIIBUbQoleuTP-Wz1NJksuYN0Y3CCIyg"
)

BASE_CONSENSUS_BOOTNODES = [
    "enr:-J24QNz9lbrKbN4iSmmjtnr7SjUMk4zB7f1krHZcTZx-JRKZd0kA2gjufUROD6T3sOWDVDnFJRvqBBo62zuF-hYCohOGAYiOoEyEgmlkgnY0gmlwhAPniryHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQKNVFlCxh_B-716tTs-h1vMzZkSs1FTu_OYTNjgufplG4N0Y3CCJAaDdWRwgiQG",
    "enr:-J24QH-f1wt99sfpHy4c0QJM-NfmsIfmlLAMMcgZCUEgKG_BBYFc6FwYgaMJMQN5dsRBJApIok0jFn-9CS842lGpLmqGAYiOoDRAgmlkgnY0gmlwhLhIgb2Hb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJ9FTIv8B9myn1MWaC_2lJ-sMoeCDkusCsk4BYHjjCq04N0Y3CCJAaDdWRwgiQG",
    "enr:-J24QDXyyxvQYsd0yfsN0cRr1lZ1N11zGTplMNlW4xNEc7LkPXh0NAJ9iSOVdRO95GPYAIc6xmyoCCG6_0JxdL3a0zaGAYiOoAjFgmlkgnY0gmlwhAPckbGHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJwoS7tzwxqXSyFL7g0JM-KWVbgvjfB8JA__T7yY_cYboN0Y3CCJAaDdWRwgiQG",
    "enr:-J24QHmGyBwUZXIcsGYMaUqGGSl4CFdx9Tozu-vQCn5bHIQbR7On7dZbU61vYvfrJr30t0iahSqhc64J46MnUO2JvQaGAYiOoCKKgmlkgnY0gmlwhAPnCzSHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQINc4fSijfbNIiGhcgvwjsjxVFJHUstK9L1T8OTKUjgloN0Y3CCJAaDdWRwgiQG",
    "enr:-J24QG3ypT4xSu0gjb5PABCmVxZqBjVw9ca7pvsI8jl4KATYAnxBmfkaIuEqy9sKvDHKuNCsy57WwK9wTt2aQgcaDDyGAYiOoGAXgmlkgnY0gmlwhDbGmZaHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQIeAK_--tcLEiu7HvoUlbV52MspE0uCocsx1f_rYvRenIN0Y3CCJAaDdWRwgiQG",
]

BASE_EXECUTION_BOOTNODES = [
    "enode://87a32fd13bd596b2ffca97020e31aef4ddcc1bbd4b95bb633d16c1329f654f34049ed240a36b449fda5e5225d70fe40bc667f53c304b71f8e68fc9d448690b51@3.231.138.188:30301",
    "enode://ca21ea8f176adb2e229ce2d700830c844af0ea941a1d8152a9513b966fe525e809c3a6c73a2c18a12b74ed6ec4380edf91662778fe0b79f6a591236e49e176f9@184.72.129.189:9200",
    "enode://acf4507a211ba7c1e52cdf4eef62cdc3c32e7c9c47998954f7ba024026f9a6b2150cd3f0b734d9c78e507ab70d59ba61dfe5c45e1078c7ad0775fb251d7735a2@3.220.145.177:30301",
    "enode://8a5a5006159bf079d06a04e5eceab2a1ce6e0f721875b2a9c96905336219dbe14203d38f70f3754686a6324f786c2f9852d8c0dd3adac2d080f4db35efc678c5@3.231.11.52:9200",
    "enode://cdadbe835308ad3557f9a1de8db411da1a260a98f8421d62da90e71da66e55e98aaa8e90aa7ce01b408a54e4bd2253d701218081ded3dbe5efbbc7b41d7cef79@54.198.153.150:30301",
]
BASECTL_ENODE_WITH_DISCPORT = (
    "enode://d7dfaea49c7ef37701e668652bcf1bc63d3abb2ae97593374a949e175e4ff128730a2f35199f3462a56298b981dfc395a5abebd2d6f0284ffe5bdc3d8e258b86@127.0.0.1:30304?discport=30301"
)

DISCV5 = b"discv5"
BASE_V0 = b"basev0"


def unhex(text):
    return bytes.fromhex(text)


def stream(label, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/discv5/vectors/" + label.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def secret_from(label):
    counter = 0
    while True:
        candidate = stream("%s-%d" % (label, counter), 32)
        if 1 <= int.from_bytes(candidate, "big") < ref.N:
            return candidate
        counter += 1


def check(condition, what):
    if not condition:
        raise SystemExit("vector self-check failed: " + what)


def array(data):
    return "[" + ", ".join("0x%02x" % value for value in data) + "]"


def slice_literal(data):
    return "&" + array(data)


def text_literal(text):
    check('"' not in text and "\\" not in text, "text literal")
    return '"' + text + '"'


class Writer:
    def __init__(self):
        self.parts = []

    def constant(self, name, kind, value):
        self.parts.append("pub const %s: %s = %s;\n" % (name, kind, value))

    def table(self, name, kind, rows):
        text = "pub const %s: &[%s] = &[\n" % (name, kind)
        for row in rows:
            text += "    (" + ", ".join(row) + "),\n"
        text += "];\n"
        self.parts.append(text)

    def items(self, name, kind, values):
        text = "pub const %s: &[%s] = &[\n" % (name, kind)
        for value in values:
            text += "    " + value + ",\n"
        text += "];\n"
        self.parts.append(text)

    def render(self):
        return "\n".join(self.parts)


def keccak_self_check():
    samples = [b"", b"abc", stream("keccak", 135), stream("keccak", 136), stream("keccak", 137), stream("keccak", 400)]
    if shutil.which("cast") is None:
        return
    for sample in samples:
        check(ref.keccak256(sample) == ref.cast_keccak(sample), "keccak256 against cast")


def spec_identities():
    a_point = ref.public_point(unhex(NODE_A_KEY))
    b_point = ref.public_point(unhex(NODE_B_KEY))
    check(ref.node_id_of(a_point) == unhex(NODE_A_ID), "node a id")
    check(ref.node_id_of(b_point) == unhex(NODE_B_ID), "node b id")
    return a_point, b_point


def ping_plaintext(request_id, enr_seq):
    return b"\x01" + ref.rlp_encode([request_id, enr_seq])


def emit_primitives(writer):
    public = ref.decompress(unhex(SPEC_ECDH_PUBLIC))
    check(ref.ecdh_compressed(unhex(SPEC_ECDH_SECRET), public) == unhex(SPEC_ECDH_SHARED), "spec ecdh")
    rows = [(array(unhex(SPEC_ECDH_SECRET)), array(ref.uncompressed(public)), array(unhex(SPEC_ECDH_SHARED)))]
    parities = set()
    index = 0
    while index < 12 or len(parities) < 4:
        secret = secret_from("ecdh-secret-%d" % index)
        peer = ref.public_point(secret_from("ecdh-peer-%d" % index))
        shared = ref.ecdh_compressed(secret, peer)
        parities.add((shared[0], peer[1] & 1))
        rows.append((array(secret), array(ref.uncompressed(peer)), array(shared)))
        index += 1
    peer = ref.public_point(secret_from("ecdh-peer-edge"))
    for scalar in (1, 2, ref.N - 1, ref.N - 2):
        secret = scalar.to_bytes(32, "big")
        rows.append((array(secret), array(ref.uncompressed(peer)), array(ref.ecdh_compressed(secret, peer))))
    writer.table("ECDH_CASES", "([u8; 32], [u8; 64], [u8; 33])", rows)

    rows = []
    for index in range(10):
        point = ref.public_point(secret_from("decompress-%d" % index))
        rows.append((array(ref.compress(point)), array(ref.uncompressed(point))))
    x = ref.N
    found = 0
    while found < 2:
        for odd in (False, True):
            point = ref.lift_x(x, odd)
            if point is not None:
                rows.append((array(ref.compress(point)), array(ref.uncompressed(point))))
        if ref.lift_x(x, False) is not None:
            found += 1
        x += 1
    writer.table("DECOMPRESS_CASES", "([u8; 33], [u8; 64])", rows)

    invalid = []
    x = 1
    while len(invalid) < 3:
        if ref.lift_x(x, False) is None:
            invalid.append(bytes([2 + len(invalid) % 2]) + x.to_bytes(32, "big"))
        x += 1
    x = ref.N
    while ref.lift_x(x, False) is not None:
        x += 1
    invalid.append(b"\x02" + x.to_bytes(32, "big"))
    invalid.append(b"\x03" + ref.P.to_bytes(32, "big"))
    invalid.append(b"\x02" + (ref.P + 1).to_bytes(32, "big"))
    invalid.append(b"\x02" + bytes(32))
    invalid.append(b"\x03" + bytes([0xFF] * 32))
    good = ref.compress(ref.public_point(secret_from("decompress-0")))
    for prefix in (0, 1, 4, 5, 6, 7):
        invalid.append(bytes([prefix]) + good[1:])
    writer.items("INVALID_COMPRESSED", "[u8; 33]", [array(item) for item in invalid])

    a_id, b_id = unhex(NODE_A_ID), unhex(NODE_B_ID)
    dest = ref.decompress(unhex(SPEC_KDF_DEST_PUBKEY))
    shared = ref.ecdh_compressed(unhex(SPEC_KDF_EPHEMERAL_KEY), dest)
    challenge = unhex(SPEC_CHALLENGE_SEQ_0)
    initiator, recipient = ref.session_keys(shared, challenge, a_id, b_id)
    check(initiator == unhex(SPEC_KDF_INITIATOR_KEY) and recipient == unhex(SPEC_KDF_RECIPIENT_KEY), "spec kdf")
    rows = [(
        array(unhex(SPEC_KDF_EPHEMERAL_KEY)), array(ref.uncompressed(dest)), array(a_id), array(b_id),
        slice_literal(challenge), array(initiator), array(recipient),
    )]
    for index in range(4):
        secret = secret_from("kdf-secret-%d" % index)
        peer = ref.public_point(secret_from("kdf-peer-%d" % index))
        first, second = stream("kdf-a-%d" % index, 32), stream("kdf-b-%d" % index, 32)
        data = stream("kdf-challenge-%d" % index, 63)
        initiator, recipient = ref.session_keys(ref.ecdh_compressed(secret, peer), data, first, second)
        rows.append((
            array(secret), array(ref.uncompressed(peer)), array(first), array(second),
            slice_literal(data), array(initiator), array(recipient),
        ))
    writer.table("KEY_DERIVATION_CASES", "([u8; 32], [u8; 64], [u8; 32], [u8; 32], &[u8], [u8; 16], [u8; 16])", rows)

    static_key = unhex(SPEC_SIGN_STATIC_KEY)
    ephemeral_pubkey = unhex(SPEC_SIGN_EPHEMERAL_PUBKEY)
    digest = ref.id_signature_digest(challenge, ephemeral_pubkey, b_id)
    signature = ref.ecdsa_sign(static_key, digest)
    check(signature == unhex(SPEC_ID_SIGNATURE), "spec id signature")
    check(ref.ecdsa_verify(ref.public_point(static_key), digest, signature), "spec id signature verifies")
    high = ref.ecdsa_sign(static_key, digest, high_s=True)
    check(ref.ecdsa_verify(ref.public_point(static_key), digest, high), "high s signature is mathematically valid")
    rows = [(
        array(static_key), array(ref.uncompressed(ref.public_point(static_key))), slice_literal(challenge),
        array(ephemeral_pubkey), array(b_id), array(signature), array(high),
    )]
    for index in range(3):
        secret = secret_from("sign-secret-%d" % index)
        data = stream("sign-challenge-%d" % index, 63)
        key = ref.compress(ref.public_point(secret_from("sign-ephemeral-%d" % index)))
        target = stream("sign-target-%d" % index, 32)
        digest = ref.id_signature_digest(data, key, target)
        rows.append((
            array(secret), array(ref.uncompressed(ref.public_point(secret))), slice_literal(data), array(key),
            array(target), array(ref.ecdsa_sign(secret, digest)), array(ref.ecdsa_sign(secret, digest, high_s=True)),
        ))
    writer.table("ID_SIGNATURE_CASES", "([u8; 32], [u8; 64], &[u8], [u8; 33], [u8; 32], [u8; 64], [u8; 64])", rows)


def emit_packets(writer):
    a_point, b_point = spec_identities()
    a_key, b_key = unhex(NODE_A_KEY), unhex(NODE_B_KEY)
    a_id, b_id = unhex(NODE_A_ID), unhex(NODE_B_ID)
    zero_iv = bytes(16)
    writer.constant("NODE_A_KEY", "[u8; 32]", array(a_key))
    writer.constant("NODE_B_KEY", "[u8; 32]", array(b_key))
    writer.constant("NODE_A_ID", "[u8; 32]", array(a_id))
    writer.constant("NODE_B_ID", "[u8; 32]", array(b_id))
    writer.constant("NODE_A_PUBKEY", "[u8; 64]", array(ref.uncompressed(a_point)))
    writer.constant("NODE_B_PUBKEY", "[u8; 64]", array(ref.uncompressed(b_point)))

    packet = unhex(SPEC_PING_PACKET)
    iv, header, message = ref.unmask(b_id, packet)
    check(header[:9] == DISCV5 + b"\x00\x01\x00" and header[23:] == a_id, "spec ping header")
    check(header[9:21] == unhex(SPEC_PING_NONCE), "spec ping nonce")
    plaintext = ref.gcm_open(unhex(SPEC_PING_READ_KEY), header[9:21], message, iv + header)
    check(plaintext == ping_plaintext(unhex(SPEC_PING_REQUEST_ID), SPEC_PING_ENR_SEQ), "spec ping plaintext")
    rebuilt = ref.message_packet(DISCV5, a_id, b_id, iv, header[9:21], unhex(SPEC_PING_READ_KEY), plaintext)
    check(rebuilt == packet, "spec ping rebuild")
    rows = [(
        array(DISCV5), array(a_id), array(b_id), array(iv), array(header[9:21]), array(unhex(SPEC_PING_READ_KEY)),
        slice_literal(plaintext), slice_literal(packet),
    )]
    shapes = [(DISCV5, 4, 7), (BASE_V0, 1, 2), (BASE_V0, 8, 1 << 40), (BASE_V0, 8, 0), (DISCV5, 8, (1 << 64) - 1)]
    for index, (protocol, id_length, enr_seq) in enumerate(shapes):
        label = "message-%d" % index
        src, dest = stream(label + "-src", 32), stream(label + "-dest", 32)
        iv, nonce, key = stream(label + "-iv", 16), stream(label + "-nonce", 12), stream(label + "-key", 16)
        plaintext = ping_plaintext(stream(label + "-id", id_length), enr_seq)
        rows.append((
            array(protocol), array(src), array(dest), array(iv), array(nonce), array(key), slice_literal(plaintext),
            slice_literal(ref.message_packet(protocol, src, dest, iv, nonce, key, plaintext)),
        ))
    writer.table(
        "MESSAGE_PACKETS", "([u8; 6], [u8; 32], [u8; 32], [u8; 16], [u8; 12], [u8; 16], &[u8], &[u8])", rows,
    )

    packet, challenge = ref.whoareyou_packet(DISCV5, b_id, zero_iv, unhex(SPEC_REQUEST_NONCE), unhex(SPEC_ID_NONCE), 0)
    check(packet == unhex(SPEC_WHOAREYOU_PACKET), "spec whoareyou packet")
    check(challenge == unhex(SPEC_CHALLENGE_SEQ_0), "spec challenge data")
    rows = [(
        array(DISCV5), array(b_id), array(zero_iv), array(unhex(SPEC_REQUEST_NONCE)), array(unhex(SPEC_ID_NONCE)),
        "0", slice_literal(packet), slice_literal(challenge),
    )]
    for index, (protocol, enr_seq) in enumerate([(DISCV5, 1), (BASE_V0, 0), (BASE_V0, 0x0102030405060708), (BASE_V0, 77)]):
        label = "whoareyou-%d" % index
        dest, iv = stream(label + "-dest", 32), stream(label + "-iv", 16)
        nonce, id_nonce = stream(label + "-nonce", 12), stream(label + "-id-nonce", 16)
        packet, challenge = ref.whoareyou_packet(protocol, dest, iv, nonce, id_nonce, enr_seq)
        rows.append((
            array(protocol), array(dest), array(iv), array(nonce), array(id_nonce), str(enr_seq),
            slice_literal(packet), slice_literal(challenge),
        ))
    writer.table("WHOAREYOU_PACKETS", "([u8; 6], [u8; 32], [u8; 16], [u8; 12], [u8; 16], u64, &[u8], &[u8])", rows)

    ephemeral = unhex(SPEC_EPHEMERAL_KEY)
    check(ref.compress(ref.public_point(ephemeral)) == unhex(SPEC_EPHEMERAL_PUBKEY), "spec ephemeral pubkey")
    nonce = unhex(SPEC_PING_NONCE)
    plaintext = ping_plaintext(unhex(SPEC_PING_REQUEST_ID), 1)
    record = ref.enr_text_to_raw(SPEC_HANDSHAKE_ENR_RECORD)
    parsed = ref.enr_parse(record)
    check(parsed["node_id"] == a_id, "spec handshake record belongs to node a")
    rows = []
    spec_cases = [
        (SPEC_HANDSHAKE_PACKET, SPEC_CHALLENGE_SEQ_1, b"", SPEC_HANDSHAKE_READ_KEY),
        (SPEC_HANDSHAKE_ENR_PACKET, SPEC_CHALLENGE_SEQ_0, record, SPEC_HANDSHAKE_ENR_READ_KEY),
    ]
    for packet_hex, challenge_hex, case_record, read_key in spec_cases:
        packet, initiator, recipient = ref.handshake_packet(
            DISCV5, a_key, b_point, zero_iv, nonce, unhex(challenge_hex), ephemeral, case_record, plaintext,
        )
        check(packet == unhex(packet_hex), "spec handshake packet")
        check(initiator == unhex(read_key), "spec handshake read key")
        rows.append((
            array(DISCV5), array(a_key), array(b_key), array(zero_iv), array(nonce), slice_literal(unhex(challenge_hex)),
            array(ephemeral), slice_literal(case_record), array(initiator), array(recipient), slice_literal(plaintext),
            slice_literal(packet),
        ))
    for index, protocol in enumerate([BASE_V0, BASE_V0, DISCV5]):
        label = "handshake-%d" % index
        src_key, dest_key = secret_from(label + "-src"), secret_from(label + "-dest")
        dest_point = ref.public_point(dest_key)
        iv, case_nonce = stream(label + "-iv", 16), stream(label + "-nonce", 12)
        _, challenge = ref.whoareyou_packet(
            protocol, ref.node_id_of(ref.public_point(src_key)), stream(label + "-challenge-iv", 16),
            stream(label + "-request-nonce", 12), stream(label + "-id-nonce", 16), index,
        )
        case_record = b""
        if index != 1:
            case_record = ref.enr_sign(src_key, 3 + index, [(b"ip", bytes([10, 0, 0, 1 + index])), (b"udp", 30303)])
        case_plaintext = b"\x03" + ref.rlp_encode([stream(label + "-id", 8), [256, 255, 254]])
        case_ephemeral = secret_from(label + "-ephemeral")
        packet, initiator, recipient = ref.handshake_packet(
            protocol, src_key, dest_point, iv, case_nonce, challenge, case_ephemeral, case_record, case_plaintext,
        )
        rows.append((
            array(protocol), array(src_key), array(dest_key), array(iv), array(case_nonce), slice_literal(challenge),
            array(case_ephemeral), slice_literal(case_record), array(initiator), array(recipient),
            slice_literal(case_plaintext), slice_literal(packet),
        ))
    writer.table(
        "HANDSHAKE_PACKETS",
        "([u8; 6], [u8; 32], [u8; 32], [u8; 16], [u8; 12], &[u8], [u8; 32], &[u8], [u8; 16], [u8; 16], &[u8], &[u8])",
        rows,
    )


def emit_malformed(writer):
    dest = unhex(NODE_B_ID)
    src = unhex(NODE_A_ID)
    iv = stream("malformed-iv", 16)
    nonce = stream("malformed-nonce", 12)
    body = stream("malformed-body", 40)
    signature = stream("malformed-signature", 64)
    key = ref.compress(ref.public_point(secret_from("malformed-key")))

    def raw_header(protocol, version, flag, authdata_size, authdata):
        return protocol + version + bytes([flag]) + nonce + authdata_size.to_bytes(2, "big") + authdata

    def build(flag, authdata, message, protocol=DISCV5, version=b"\x00\x01", size=None):
        declared = len(authdata) if size is None else size
        return ref.assemble(dest, iv, raw_header(protocol, version, flag, declared, authdata), message)

    good_handshake = src + bytes([64, 33]) + signature + key
    cases = [
        ("unknown flag", build(3, src, body)),
        ("message authdata one byte short", build(0, src[:31], body)),
        ("message authdata one byte long", build(0, src + b"\x00", body)),
        ("whoareyou authdata one byte short", build(1, bytes(23), body)),
        ("whoareyou authdata one byte long", build(1, bytes(25), body)),
        ("whoareyou with trailing message", build(1, bytes(24), b"\x00")),
        ("handshake signature size 63", build(2, src + bytes([63, 33]) + signature + key, body)),
        ("handshake signature size 65", build(2, src + bytes([65, 33]) + signature + key + b"\x00", body)),
        ("handshake key size 32", build(2, src + bytes([64, 32]) + signature + key, body)),
        ("handshake authdata shorter than its head", build(2, src + bytes([64]), body)),
        ("handshake authdata shorter than signature and key", build(2, good_handshake[:-1], body)),
        ("unsupported version", build(0, src, body, version=b"\x00\x02")),
        ("foreign protocol id", build(0, src, body, protocol=b"discv4")),
        ("authdata size beyond the datagram", build(0, src, body, size=32 + len(body) + 1)),
        ("authdata size far beyond the datagram", build(0, src, body, size=0xFFFF)),
        ("shorter than the minimum packet", build(0, src, b"")[:62]),
        ("longer than the maximum packet", build(0, src, bytes(1281 - 16 - 23 - 32))),
    ]
    check(len(cases[-1][1]) == 1281, "oversized packet is one byte too long")
    accepted = [
        ("minimum size whoareyou", build(1, bytes(24), b"")),
        ("maximum size message", build(0, src, bytes(1280 - 16 - 23 - 32))),
        ("handshake without record", build(2, good_handshake, body)),
    ]
    check(len(accepted[0][1]) == 63 and len(accepted[1][1]) == 1280, "boundary packet sizes")
    writer.constant("MALFORMED_DEST", "[u8; 32]", array(dest))
    writer.table("MALFORMED_PACKETS", "(&str, &[u8])", [(text_literal(name), slice_literal(data)) for name, data in cases])
    writer.table("BOUNDARY_PACKETS", "(&str, &[u8])", [(text_literal(name), slice_literal(data)) for name, data in accepted])


def emit_messages(writer):
    request_id, enr_seq, encoded = SIGP_PING
    check(b"\x01" + ref.rlp_encode([unhex(request_id), enr_seq]) == unhex(encoded), "sigp ping")
    rows = [(slice_literal(unhex(request_id)), str(enr_seq), slice_literal(unhex(encoded)))]
    for index, (length, seq) in enumerate([(0, 0), (1, 127), (1, 128), (8, (1 << 64) - 1), (4, 2), (3, 1 << 32)]):
        identifier = stream("ping-id-%d" % index, length)
        if index == 1:
            identifier = b"\x00"
        if index == 2:
            identifier = b"\x7f"
        rows.append((slice_literal(identifier), str(seq), slice_literal(b"\x01" + ref.rlp_encode([identifier, seq]))))
    writer.table("PING_CASES", "(&[u8], u64, &[u8])", rows)

    request_id, enr_seq, ip, port, encoded = SIGP_PONG
    check(b"\x02" + ref.rlp_encode([unhex(request_id), enr_seq, unhex(ip), port]) == unhex(encoded), "sigp pong")
    rows = [(slice_literal(unhex(request_id)), str(enr_seq), slice_literal(unhex(ip)), str(port), slice_literal(unhex(encoded)))]
    shapes = [(4, 0, 0), (16, 9, 65535), (4, 1 << 50, 1), (16, 3, 127), (4, 5, 128), (4, 5, 256)]
    for index, (ip_length, seq, port) in enumerate(shapes):
        identifier = stream("pong-id-%d" % index, 8)
        ip = stream("pong-ip-%d" % index, ip_length)
        rows.append((
            slice_literal(identifier), str(seq), slice_literal(ip), str(port),
            slice_literal(b"\x02" + ref.rlp_encode([identifier, seq, ip, port])),
        ))
    writer.table("PONG_CASES", "(&[u8], u64, &[u8], u16, &[u8])", rows)

    request_id, distances, encoded = SIGP_FINDNODE
    check(b"\x03" + ref.rlp_encode([unhex(request_id), distances]) == unhex(encoded), "sigp findnode")
    rows = [(slice_literal(unhex(request_id)), "&[256]", slice_literal(unhex(encoded)))]
    for index, distances in enumerate([[], [0], [256, 255, 254], [1, 127, 128, 129, 255, 256], list(range(240, 257))]):
        identifier = stream("findnode-id-%d" % index, 8)
        rows.append((
            slice_literal(identifier), "&[" + ", ".join(str(value) for value in distances) + "]",
            slice_literal(b"\x03" + ref.rlp_encode([identifier, distances])),
        ))
    writer.table("FINDNODE_CASES", "(&[u8], &[u16], &[u8])", rows)

    rows = []
    for request_id, total, records, encoded in (SIGP_NODES_EMPTY, SIGP_NODES_ONE, SIGP_NODES_TWO):
        raws = [ref.enr_text_to_raw(record if record.startswith("enr:") else "enr:" + record) for record in records]
        for raw in raws:
            ref.enr_parse(raw)
        built = b"\x04" + ref.rlp_encode_mixed([unhex(request_id), total, [ref.Raw(raw) for raw in raws]])
        check(built == unhex(encoded), "sigp nodes")
        rows.append((
            slice_literal(unhex(request_id)), str(total), "&[" + ", ".join(slice_literal(raw) for raw in raws) + "]",
            slice_literal(built),
        ))
    raws = [ref.enr_text_to_raw(text) for text in BASE_CONSENSUS_BOOTNODES]
    identifier = stream("nodes-id", 8)
    built = b"\x04" + ref.rlp_encode_mixed([identifier, 3, [ref.Raw(raw) for raw in raws]])
    rows.append((
        slice_literal(identifier), "3", "&[" + ", ".join(slice_literal(raw) for raw in raws) + "]", slice_literal(built),
    ))
    writer.table("NODES_CASES", "(&[u8], u64, &[&[u8]], &[u8])", rows)

    rows = []
    for index, (protocol_length, payload_length) in enumerate([(0, 0), (1, 1), (3, 55), (5, 56), (12, 700)]):
        identifier = stream("talkreq-id-%d" % index, 8)
        protocol = stream("talkreq-protocol-%d" % index, protocol_length)
        payload = stream("talkreq-payload-%d" % index, payload_length)
        rows.append((
            slice_literal(identifier), slice_literal(protocol), slice_literal(payload),
            slice_literal(b"\x05" + ref.rlp_encode([identifier, protocol, payload])),
        ))
    writer.table("TALK_REQUEST_CASES", "(&[u8], &[u8], &[u8], &[u8])", rows)

    rows = []
    for index, payload_length in enumerate([0, 1, 55, 56, 900]):
        identifier = stream("talkresp-id-%d" % index, 8)
        payload = stream("talkresp-payload-%d" % index, payload_length)
        rows.append((
            slice_literal(identifier), slice_literal(payload),
            slice_literal(b"\x06" + ref.rlp_encode([identifier, payload])),
        ))
    writer.table("TALK_RESPONSE_CASES", "(&[u8], &[u8], &[u8])", rows)

    identifier = b"\x01\x02"
    record = ref.enr_text_to_raw(EIP778_RECORD)
    invalid = [
        b"",
        b"\x01",
        b"\x00" + ref.rlp_encode([identifier, 1]),
        b"\x0b" + ref.rlp_encode([identifier, 1]),
        b"\x01" + ref.rlp_encode([identifier]),
        b"\x01" + ref.rlp_encode([identifier, 1, 2]),
        b"\x01" + ref.rlp_encode([identifier, 1]) + b"\x00",
        b"\x01" + ref.rlp_encode([stream("long-id", 9), 1]),
        b"\x01" + ref.rlp_encode([identifier, 1 << 64]),
        b"\x01" + ref.rlp_encode([identifier, b"\x00\x01"]),
        b"\x01" + ref.rlp_encode([[identifier], 1]),
        b"\x01" + ref.rlp_encode(identifier),
        b"\x02" + ref.rlp_encode([identifier, 1, bytes(5), 30303]),
        b"\x02" + ref.rlp_encode([identifier, 1, bytes(4), 65536]),
        b"\x02" + ref.rlp_encode([identifier, 1, bytes(4)]),
        b"\x03" + ref.rlp_encode([identifier, [257]]),
        b"\x03" + ref.rlp_encode([identifier, 256]),
        b"\x03" + ref.rlp_encode([identifier, [1], [2]]),
        b"\x04" + ref.rlp_encode([identifier, 1, [b"\x01\x02\x03"]]),
        b"\x04" + ref.rlp_encode_mixed([identifier, 1, [ref.Raw(record[:-1] + bytes([record[-1] ^ 1]))]]),
        b"\x04" + ref.rlp_encode_mixed([identifier, 1, ref.Raw(record)]),
        b"\x04" + ref.rlp_encode([identifier, 1]),
        b"\x05" + ref.rlp_encode([identifier, b"p"]),
        b"\x05" + ref.rlp_encode([identifier, [b"p"], b"x"]),
        b"\x06" + ref.rlp_encode([identifier]),
        b"\x06" + ref.rlp_encode([identifier, b"x", b"y"]),
        b"\x01\xc3\x82\x01",
        b"\x01\xc2\x81\x05\x01",
    ]
    writer.items("INVALID_MESSAGES", "&[u8]", [slice_literal(item) for item in invalid])


def enr_row(text):
    raw = ref.enr_text_to_raw(text)
    check(ref.enr_raw_to_text(raw) == text, "enr text is canonical")
    parsed = ref.enr_parse(raw)
    pairs = parsed["pairs"]
    port = lambda key: str(int.from_bytes(pairs[key], "big")) if key in pairs else "0"
    return (
        text_literal(text), slice_literal(raw), str(parsed["seq"]), array(parsed["node_id"]),
        array(ref.uncompressed(parsed["point"])), slice_literal(pairs.get(b"ip", b"")), port(b"udp"), port(b"tcp"),
        slice_literal(ref.rlp_encode(pairs[b"opstack"]) if b"opstack" in pairs else b""),
    )


def emit_records(writer):
    raw = ref.enr_text_to_raw(EIP778_RECORD)
    parsed = ref.enr_parse(raw)
    key = unhex(EIP778_KEY)
    check(parsed["node_id"] == unhex(EIP778_NODE_ID), "eip-778 node id")
    check(ref.public_point(key) == parsed["point"], "eip-778 key")
    check(parsed["seq"] == 1 and parsed["pairs"][b"ip"] == bytes([127, 0, 0, 1]), "eip-778 fields")
    check(int.from_bytes(parsed["pairs"][b"udp"], "big") == 30303, "eip-778 udp")
    texts = [EIP778_RECORD, SPEC_HANDSHAKE_ENR_RECORD, SIGP_HANDSHAKE_RECORD] + SIGP_NODES_TWO[2] + BASE_CONSENSUS_BOOTNODES
    writer.table(
        "ENR_CASES", "(&str, &[u8], u64, [u8; 32], [u8; 64], &[u8], u16, u16, &[u8])", [enr_row(text) for text in texts],
    )

    pairs = [(b"ip", bytes([127, 0, 0, 1])), (b"udp", 30303)]
    rebuilt = ref.enr_sign(key, 1, pairs)
    check(rebuilt == raw, "eip-778 record is reproduced by deterministic signing")
    rows = [(array(key), "1", array(bytes([127, 0, 0, 1])), "30303", "0", slice_literal(b""), slice_literal(raw))]
    for index in range(4):
        secret = secret_from("enr-sign-%d" % index)
        ip = stream("enr-sign-ip-%d" % index, 4)
        udp, tcp = 1000 + index, (0 if index % 2 == 0 else 40000 + index)
        opstack = b"" if index < 2 else bytes([0x85, 0x42, index])
        case_pairs = [(b"ip", ip), (b"udp", udp)]
        if tcp:
            case_pairs.append((b"tcp", tcp))
        if opstack:
            case_pairs.append((b"opstack", opstack))
        seq = [1, 0x80, 1 << 40, (1 << 64) - 1][index]
        rows.append((
            array(secret), str(seq), array(ip), str(udp), str(tcp), slice_literal(opstack),
            slice_literal(ref.enr_sign(secret, seq, case_pairs)),
        ))
    writer.table("ENR_SIGN_CASES", "([u8; 32], u64, [u8; 4], u16, u16, &[u8], &[u8])", rows)

    secret = secret_from("enr-invalid")
    base_pairs = [(b"ip", bytes([10, 1, 2, 3])), (b"udp", 9000)]
    good = ref.enr_sign(secret, 5, base_pairs)
    ref.enr_parse(good)
    items = ref.rlp_decode(good)

    def resign(content_items, key=secret):
        signature = ref.ecdsa_sign(key, ref.keccak256(ref.rlp_encode_mixed(content_items)))
        return ref.rlp_encode_mixed([signature] + content_items)

    compressed = ref.compress(ref.public_point(secret))
    invalid = [
        ("flipped signature bit", good[:10] + bytes([good[10] ^ 1]) + good[11:]),
        ("flipped content bit", good[:-1] + bytes([good[-1] ^ 1])),
        ("signed by another key", resign([5, b"id", b"v4", b"ip", bytes(4), b"secp256k1", compressed], secret_from("enr-other"))),
        ("unsorted keys", ref.enr_sign(secret, 5, [(b"zz", b"1")] + base_pairs, sort=False)),
        ("duplicate keys", resign([5, b"id", b"v4", b"ip", bytes(4), b"ip", bytes(4), b"secp256k1", compressed])),
        ("missing id", resign([5, b"ip", bytes(4), b"secp256k1", compressed])),
        ("unknown identity scheme", resign([5, b"id", b"v5", b"secp256k1", compressed])),
        ("missing public key", resign([5, b"id", b"v4", b"ip", bytes(4)])),
        ("public key of wrong length", resign([5, b"id", b"v4", b"secp256k1", compressed[:32]])),
        ("key without value", resign([5, b"id", b"v4", b"secp256k1", compressed, b"udp"])),
        ("sequence with leading zero", resign([b"\x00\x05", b"id", b"v4", b"secp256k1", compressed])),
        ("sequence wider than 64 bits", resign([1 << 64, b"id", b"v4", b"secp256k1", compressed])),
        ("sequence is a list", resign([[5], b"id", b"v4", b"secp256k1", compressed])),
        ("key is a list", resign([5, [b"id"], b"v4", b"secp256k1", compressed])),
        ("oversized record", ref.enr_sign(secret, 5, base_pairs + [(b"pad", bytes(190))])),
        ("high s signature", ref.enr_sign(secret, 5, base_pairs, high_s=True)),
        ("trailing byte", good + b"\x00"),
        ("truncated", good[:-1]),
        ("not a list", ref.rlp_encode(good)),
        ("signature of wrong length", ref.rlp_encode_mixed([items[0][:63]] + items[1:])),
        ("empty list", b"\xc0"),
        ("empty input", b""),
        ("only a signature", ref.rlp_encode([items[0]])),
    ]
    check(len(ref.enr_sign(secret, 5, base_pairs + [(b"pad", bytes(190))])) > 300, "oversized record is oversized")
    pad_length = 190
    while len(ref.enr_sign(secret, 5, base_pairs + [(b"pad", bytes(pad_length))])) > 300:
        pad_length -= 1
    largest = ref.enr_sign(secret, 5, base_pairs + [(b"pad", bytes(pad_length))])
    check(len(largest) == 300, "largest record is exactly 300 bytes")
    invalid.append(("one byte over the size limit", ref.enr_sign(secret, 5, base_pairs + [(b"pad", bytes(pad_length + 1))])))
    ref.enr_parse(largest)
    writer.constant("ENR_LARGEST", "&[u8]", slice_literal(largest))
    writer.table("ENR_INVALID", "(&str, &[u8])", [(text_literal(name), slice_literal(data)) for name, data in invalid])

    rows = []
    for url in BASE_EXECUTION_BOOTNODES + [BASECTL_ENODE_WITH_DISCPORT]:
        body = url[len("enode://"):]
        key_hex, rest = body.split("@")
        host, _, query = rest.partition("?")
        ip_text, port_text = host.split(":")
        point = (int(key_hex[:64], 16), int(key_hex[64:], 16))
        check(ref.lift_x(point[0], point[1] & 1 == 1) == point, "enode key is on the curve")
        udp = int(query.split("=")[1]) if query else int(port_text)
        rows.append((
            text_literal(url), array(unhex(key_hex)), array(ref.node_id_of(point)),
            array(bytes(int(part) for part in ip_text.split("."))), str(udp), str(int(port_text)),
        ))
    writer.table("ENODE_CASES", "(&str, [u8; 64], [u8; 32], [u8; 4], u16, u16)", rows)


def emit_distances(writer):
    rows = []
    base = stream("distance-base", 32)
    value = int.from_bytes(base, "big")
    rows.append((array(base), array(base), "0"))
    for bit in [0, 1, 7, 8, 9, 63, 64, 65, 127, 128, 200, 254, 255]:
        low_noise = int.from_bytes(stream("distance-noise-%d" % bit, 32), "big") & ((1 << bit) - 1)
        other = value ^ (1 << bit) ^ low_noise
        distance = (value ^ other).bit_length()
        check(distance == bit + 1, "distance construction")
        rows.append((array(base), array(other.to_bytes(32, "big")), str(distance)))
    rows.append((array(unhex(NODE_A_ID)), array(unhex(NODE_B_ID)), str((int(NODE_A_ID, 16) ^ int(NODE_B_ID, 16)).bit_length())))
    writer.table("LOG_DISTANCE_CASES", "([u8; 32], [u8; 32], u16)", rows)


def main():
    keccak_self_check()
    writer = Writer()
    emit_primitives(writer)
    emit_packets(writer)
    emit_malformed(writer)
    emit_messages(writer)
    emit_records(writer)
    emit_distances(writer)
    with open(os.path.join(HERE, "..", "src", "vectors.rs"), "w") as output:
        output.write(writer.render())


if __name__ == "__main__":
    main()
