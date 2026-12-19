import hashlib
import hmac
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATES = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(CRATES, "enr", "vectors"))
sys.path.insert(0, HERE)

import eip8_handshake as eip8
import oracle

rng = random.Random(0x41C5)


def kdf(shared):
    block = hashlib.sha256(b"\x00\x00\x00\x01" + shared).digest()
    return block[:16], hashlib.sha256(block[16:]).digest()


def ecies_encrypt(remote_key, ephemeral_secret, iv, plaintext, shared_mac_data):
    encryption, authentication = kdf(oracle.ecdh(ephemeral_secret, remote_key))
    ciphertext = oracle.aes_ctr(encryption, iv, plaintext)
    tag = hmac.new(authentication, iv + ciphertext + shared_mac_data, hashlib.sha256).digest()
    return b"\x04" + oracle.pubkey(ephemeral_secret) + iv + ciphertext + tag


def ecies_decrypt(secret, message, shared_mac_data):
    assert message[0] == 4
    encryption, authentication = kdf(oracle.ecdh(secret, message[1:65]))
    iv, ciphertext, tag = message[65:81], message[81:-32], message[-32:]
    assert hmac.new(authentication, iv + ciphertext + shared_mac_data, hashlib.sha256).digest() == tag
    return oracle.aes_ctr(encryption, iv, ciphertext)


def xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def eip8_seal(remote_key, ecies_secret, iv, body, padding):
    body = body + bytes(padding)
    prefix = (len(body) + 113).to_bytes(2, "big")
    return prefix + ecies_encrypt(remote_key, ecies_secret, iv, body, prefix)


def make_auth(static_secret, remote_key, ephemeral_secret, nonce, ecies_secret, iv, padding):
    signature, recid = oracle.sign(ephemeral_secret, xor(oracle.ecdh(static_secret, remote_key), nonce))
    body = oracle.rlp([signature + bytes([recid]), oracle.pubkey(static_secret), nonce, 4])
    return eip8_seal(remote_key, ecies_secret, iv, body, padding)


def make_ack(remote_key, ephemeral_secret, nonce, ecies_secret, iv, padding):
    body = oracle.rlp([oracle.pubkey(ephemeral_secret), nonce, 4])
    return eip8_seal(remote_key, ecies_secret, iv, body, padding)


def secrets(ephemeral_secret, remote_ephemeral_key, initiator_nonce, responder_nonce):
    ephemeral = oracle.ecdh(ephemeral_secret, remote_ephemeral_key)
    shared = oracle.keccak256(ephemeral + oracle.keccak256(responder_nonce + initiator_nonce))
    aes_secret = oracle.keccak256(ephemeral + shared)
    return aes_secret, oracle.keccak256(ephemeral + aes_secret)


class Direction:
    def __init__(self, aes_secret, mac_secret, seed):
        self.aes_secret = aes_secret
        self.mac_secret = mac_secret
        self.absorbed = bytearray(seed)
        self.position = 0

    def keystream(self, data):
        total = oracle.aes_ctr(self.aes_secret, bytes(16), bytes(self.position) + data)
        self.position += len(data)
        return total[-len(data) :] if data else b""

    def digest(self):
        return oracle.keccak256(bytes(self.absorbed))[:16]

    def frame(self, payload):
        header = len(payload).to_bytes(3, "big") + bytes.fromhex("c28080") + bytes(10)
        header_ciphertext = self.keystream(header)
        self.absorbed += xor(oracle.aes_ecb_block(self.mac_secret, self.digest()), header_ciphertext)
        header_mac = self.digest()
        body_ciphertext = self.keystream(payload + bytes(-len(payload) % 16))
        self.absorbed += body_ciphertext
        seed = self.digest()
        self.absorbed += xor(oracle.aes_ecb_block(self.mac_secret, seed), seed)
        return header_ciphertext + header_mac + body_ciphertext + self.digest()


def literal_snappy(data):
    out = bytearray()
    length = len(data)
    while True:
        if length < 0x80:
            out.append(length)
            break
        out.append((length & 0x7F) | 0x80)
        length >>= 7
    at = 0
    while at < len(data):
        chunk = data[at : at + 60]
        out.append((len(chunk) - 1) << 2)
        out += chunk
        at += 60
    return bytes(out)


def pattern(length):
    return bytes((index * 31 + 7) & 0xFF for index in range(length))


def check_eip8():
    static_a, static_b = bytes.fromhex(eip8.STATIC_KEY_A), bytes.fromhex(eip8.STATIC_KEY_B)
    ephemeral_a, ephemeral_b = bytes.fromhex(eip8.EPHEMERAL_KEY_A), bytes.fromhex(eip8.EPHEMERAL_KEY_B)
    nonce_a, nonce_b = bytes.fromhex(eip8.NONCE_A), bytes.fromhex(eip8.NONCE_B)
    auth, ack = bytes.fromhex(eip8.AUTH_EIP8), bytes.fromhex(eip8.ACK_EIP8)
    fields, _ = oracle.rlp_decode_at(ecies_decrypt(static_b, auth[2:], auth[:2]), 0)
    assert fields[1] == oracle.pubkey(static_a) and fields[2] == nonce_a
    aes_secret, mac_secret = secrets(ephemeral_b, oracle.pubkey(ephemeral_a), nonce_a, nonce_b)
    assert aes_secret.hex() == eip8.AES_SECRET and mac_secret.hex() == eip8.MAC_SECRET
    ingress = oracle.keccak256(xor(mac_secret, nonce_b) + auth + b"foo")
    assert ingress.hex() == eip8.INGRESS_MAC_FOO
    legacy = ecies_decrypt(static_b, bytes.fromhex(eip8.AUTH_LEGACY), b"")
    assert len(legacy) == 194 and legacy[97:161] == oracle.pubkey(static_a)
    extra, _ = oracle.rlp_decode_at(
        ecies_decrypt(static_b, bytes.fromhex(eip8.AUTH_EIP8_EXTRA)[2:], bytes.fromhex(eip8.AUTH_EIP8_EXTRA)[:2]), 0
    )
    ack_extra = bytes.fromhex(eip8.ACK_EIP8_EXTRA)
    ack_fields, _ = oracle.rlp_decode_at(ecies_decrypt(static_a, ack_extra[2:], ack_extra[:2]), 0)
    return int.from_bytes(extra[3], "big"), int.from_bytes(ack_fields[2], "big")


def main():
    out = []
    auth_extra_version, ack_extra_version = check_eip8()
    for name in [
        "STATIC_KEY_A",
        "STATIC_KEY_B",
        "EPHEMERAL_KEY_A",
        "EPHEMERAL_KEY_B",
        "NONCE_A",
        "NONCE_B",
        "AUTH_LEGACY",
        "AUTH_EIP8",
        "AUTH_EIP8_EXTRA",
        "ACK_LEGACY",
        "ACK_EIP8",
        "ACK_EIP8_EXTRA",
        "AES_SECRET",
        "MAC_SECRET",
        "INGRESS_MAC_FOO",
        "HELLO_V22",
    ]:
        out.append(oracle.rust_str("EIP8_" + name, getattr(eip8, name)))
    out.append("pub const EIP8_AUTH_EXTRA_VERSION: u64 = %d;\n" % auth_extra_version)
    out.append("pub const EIP8_ACK_EXTRA_VERSION: u64 = %d;\n" % ack_extra_version)
    hello = oracle.rlp_decode(bytes.fromhex(eip8.HELLO_V22))
    out.append("pub const EIP8_HELLO_VERSION: u64 = %d;\n" % int.from_bytes(hello[0], "big"))
    out.append(oracle.rust_hex("EIP8_HELLO_CLIENT", hello[1]))
    caps = "".join('("%s", %d), ' % (cap[0].hex(), int.from_bytes(cap[1], "big")) for cap in hello[2])
    out.append("pub const EIP8_HELLO_CAPABILITIES: &[(&str, u64)] = &[%s];\n" % caps)
    out.append("pub const EIP8_HELLO_PORT: u64 = %d;\n" % int.from_bytes(hello[3], "big"))
    out.append(oracle.rust_hex("EIP8_HELLO_NODE_KEY", hello[4]))

    rows = []
    for length in [0, 1, 15, 16, 17, 100, 300]:
        secret, ephemeral, iv = rng.randbytes(32), rng.randbytes(32), rng.randbytes(16)
        plaintext, shared_mac_data = rng.randbytes(length), rng.randbytes(rng.choice([0, 2, 5]))
        message = ecies_encrypt(oracle.pubkey(secret), ephemeral, iv, plaintext, shared_mac_data)
        assert ecies_decrypt(secret, message, shared_mac_data) == plaintext
        rows.append(
            '    ("%s", "%s", "%s", "%s", "%s", "%s"),\n'
            % (secret.hex(), ephemeral.hex(), iv.hex(), plaintext.hex(), shared_mac_data.hex(), message.hex())
        )
    out.append("pub const ECIES: &[(&str, &str, &str, &str, &str, &str)] = &[\n%s];\n" % "".join(rows))

    rows = []
    for _ in range(10):
        data = rng.randbytes(rng.choice([0, 1, 135, 136, 137, 271, 272, 273, 500]))
        cuts = sorted(rng.randrange(len(data) + 1) for _ in range(4))
        digests = [oracle.keccak256(data[:cut]).hex() for cut in cuts] + [oracle.keccak256(data).hex()]
        rows.append(
            '    ("%s", &[%s], &[%s]),\n'
            % (data.hex(), ", ".join(str(cut) for cut in cuts), ", ".join('"%s"' % d for d in digests))
        )
    out.append("pub const KECCAK_PREFIXES: &[(&str, &[usize], &[&str])] = &[\n%s];\n" % "".join(rows))

    handshake_rows = []
    frame_rows = []
    payload_sets = [
        [b"\x80" + oracle.rlp([5, b"client", [[b"eth", 68]], 0, bytes(64)]), b"\x02\xc0", rng.randbytes(1), rng.randbytes(15)],
        [rng.randbytes(16), rng.randbytes(17), rng.randbytes(32), rng.randbytes(1000)],
        [pattern(20000), rng.randbytes(255), rng.randbytes(256), pattern(65536 + 3)],
    ]
    for case in range(3):
        static_a, static_b, ephemeral_a, ephemeral_b = (rng.randbytes(32) for _ in range(4))
        nonce_a, nonce_b, ecies_a, ecies_b = (rng.randbytes(32) for _ in range(4))
        iv_a, iv_b = rng.randbytes(16), rng.randbytes(16)
        padding_a, padding_b = rng.choice([100, 150, 299]), rng.choice([0, 100, 201])
        auth = make_auth(static_a, oracle.pubkey(static_b), ephemeral_a, nonce_a, ecies_a, iv_a, padding_a)
        ack = make_ack(oracle.pubkey(static_a), ephemeral_b, nonce_b, ecies_b, iv_b, padding_b)
        aes_secret, mac_secret = secrets(ephemeral_a, oracle.pubkey(ephemeral_b), nonce_a, nonce_b)
        assert (aes_secret, mac_secret) == secrets(ephemeral_b, oracle.pubkey(ephemeral_a), nonce_a, nonce_b)
        handshake_rows.append(
            "    (&[%s], %d, %d),\n"
            % (
                ", ".join(
                    '"%s"' % value.hex()
                    for value in [
                        static_a,
                        static_b,
                        ephemeral_a,
                        ephemeral_b,
                        nonce_a,
                        nonce_b,
                        ecies_a,
                        iv_a,
                        ecies_b,
                        iv_b,
                        auth,
                        ack,
                        aes_secret,
                        mac_secret,
                    ]
                ),
                padding_a,
                padding_b,
            )
        )
        from_initiator = Direction(aes_secret, mac_secret, xor(mac_secret, nonce_b) + auth)
        from_responder = Direction(aes_secret, mac_secret, xor(mac_secret, nonce_a) + ack)
        for index, payload in enumerate(payload_sets[case]):
            direction = from_initiator if index % 2 == 0 or case == 1 else from_responder
            wire = direction.frame(payload)
            patterned = len(payload) if payload == pattern(len(payload)) and len(payload) > 1000 else 0
            frame_rows.append(
                '    (%d, %s, "%s", %d, "%s"),\n'
                % (
                    case,
                    "true" if direction is from_initiator else "false",
                    "" if patterned else payload.hex(),
                    patterned,
                    oracle.keccak256(wire).hex() if patterned else wire.hex(),
                )
            )
    out.append("pub const HANDSHAKES: &[(&[&str], usize, usize)] = &[\n%s];\n" % "".join(handshake_rows))
    out.append("pub const FRAMES: &[(usize, bool, &str, usize, &str)] = &[\n%s];\n" % "".join(frame_rows))

    static_a, static_b, ephemeral_a = (rng.randbytes(32) for _ in range(3))
    nonce_a, ecies_a, iv_a = rng.randbytes(32), rng.randbytes(32), rng.randbytes(16)
    key_a, key_b = oracle.pubkey(static_a), oracle.pubkey(static_b)
    good = make_auth(static_a, key_b, ephemeral_a, nonce_a, ecies_a, iv_a, 100)
    signature, recid = oracle.sign(ephemeral_a, xor(oracle.ecdh(static_a, key_b), nonce_a))
    full_signature = signature + bytes([recid])

    def crafted(fields):
        return eip8_seal(key_b, ecies_a, iv_a, oracle.rlp(fields), 100)

    def legacy(body):
        return ecies_encrypt(key_b, ecies_a, iv_a, body, b"")

    legacy_good = legacy(full_signature + oracle.keccak256(oracle.pubkey(ephemeral_a)) + key_a + nonce_a + b"\x00")
    flipped = bytearray(good)
    flipped[150] ^= 1
    prefix_changed = bytearray(good)
    prefix_changed[1] ^= 1
    rejected = [
        ("Accepted", good),
        ("Accepted", good + b"\xaa\xbb"),
        ("Accepted", legacy_good),
        ("Accepted", crafted([full_signature, key_a, nonce_a, 4, b"extra", [b"more"]])),
        ("NeedMore", good[:-1]),
        ("NeedMore", good[:1]),
        ("NeedMore", legacy_good[:306]),
        ("MacMismatch", bytes(flipped)),
        ("MacMismatch", bytes(prefix_changed) + b"\x00"),
        ("MacMismatch", make_auth(static_a, oracle.pubkey(rng.randbytes(32)), ephemeral_a, nonce_a, ecies_a, iv_a, 100)),
        ("MalformedCiphertext", b"\x00\x70" + bytes(0x70)),
        ("MalformedCiphertext", (200).to_bytes(2, "big") + b"\x05" + good[3:202]),
        ("InvalidKey", (200).to_bytes(2, "big") + b"\x04" + bytes(199)),
        ("InvalidSignature", crafted([bytes(32) + full_signature[32:], key_a, nonce_a, 4])),
        ("InvalidSignature", crafted([full_signature[:64] + b"\x04", key_a, nonce_a, 4])),
        ("InvalidKey", crafted([full_signature, bytes(64), nonce_a, 4])),
        ("MissingField", crafted([full_signature, key_a, nonce_a])),
        ("MissingField", crafted([])),
        ("Rlp", crafted([full_signature[:64], key_a, nonce_a, 4])),
        ("Rlp", crafted([full_signature, key_a[:63], nonce_a, 4])),
        ("Rlp", crafted([full_signature, key_a, nonce_a + b"\x00", 4])),
        ("Rlp", crafted(b"flat")),
        ("Rlp", eip8_seal(key_b, ecies_a, iv_a, b"", 0)),
        ("EphemeralKeyMismatch", legacy(full_signature + bytes(32) + key_a + nonce_a + b"\x00")),
    ]
    out.append(oracle.rust_hex("AUTH_REJECTED_SECRET", static_b))
    out.append(oracle.rust_hex("AUTH_REJECTED_INITIATOR", key_a))
    out.append(oracle.rust_hex("AUTH_REJECTED_EPHEMERAL", oracle.pubkey(ephemeral_a)))
    out.append("pub const AUTH_REJECTED_WIRE_LEN: usize = %d;\n" % len(good))
    rows = "".join('    ("%s", "%s"),\n' % (name, data.hex()) for name, data in rejected)
    out.append("pub const AUTH_REJECTED: &[(&str, &str)] = &[\n%s];\n" % rows)

    rows = []
    for case in range(6):
        client = rng.randbytes(rng.choice([0, 1, 20, 60]))
        caps = [(rng.choice([b"eth", b"snap", b"les", b"a"]), rng.choice([1, 68, 69, 127, 128, 300])) for _ in range(case)]
        port = rng.choice([0, 1, 127, 128, 30303, 65535])
        key = oracle.pubkey(rng.randbytes(32))
        encoded = oracle.rlp([5, client, [[name, version] for name, version in caps], port, key])
        rows.append(
            '    ("%s", &[%s], %d, "%s", "%s"),\n'
            % (client.hex(), "".join('("%s", %d), ' % (n.hex(), v) for n, v in caps), port, key.hex(), encoded.hex())
        )
    out.append("pub const HELLOS: &[(&str, &[(&str, u64)], u16, &str, &str)] = &[\n%s];\n" % "".join(rows))
    key = bytes(64)
    bad_hellos = [
        ("MissingField", oracle.rlp([5, b"c", [[b"eth", 68]], 0])),
        ("MissingField", oracle.rlp([5, b"c", [[b"eth"]], 0, key])),
        ("InvalidKey", oracle.rlp([5, b"c", [[b"eth", 68]], 0, key[:63]])),
        ("Rlp", oracle.rlp([5, b"c", b"eth", 0, key])),
        ("Rlp", oracle.rlp([5, b"c", [b"eth"], 0, key])),
        ("Rlp", oracle.rlp([[5], b"c", [], 0, key])),
        ("Rlp", oracle.rlp(b"hello")),
        ("Rlp", oracle.rlp([5, b"c", [], 0, key])[:-1]),
    ]
    rows = "".join('    ("%s", "%s"),\n' % (name, data.hex()) for name, data in bad_hellos)
    out.append("pub const HELLOS_REJECTED: &[(&str, &str)] = &[\n%s];\n" % rows)

    disconnects = [
        (oracle.rlp([0]), 0),
        (oracle.rlp([4]), 4),
        (oracle.rlp([16]), 16),
        (oracle.rlp([255]), 255),
        (oracle.rlp(4), 4),
        (oracle.rlp(0), 0),
        (oracle.rlp([8, b"junk"]), 8),
        (oracle.rlp([256]), -1),
        (oracle.rlp([]), -1),
        (b"", -1),
        (oracle.rlp([[4]]), -1),
    ]
    rows = "".join('    ("%s", %d),\n' % (data.hex(), reason) for data, reason in disconnects)
    out.append("pub const DISCONNECTS: &[(&str, i32)] = &[\n%s];\n" % rows)

    counts = {(b"eth", 68): 17, (b"eth", 69): 18, (b"snap", 1): 8, (b"les", 4): 21, (b"aaa", 1): 3, (b"eth", 66): 17}
    names = sorted(counts)
    rows = []
    for _ in range(14):
        local = rng.sample(names, rng.randrange(1, len(names) + 1))
        remote = rng.sample(names, rng.randrange(0, len(names) + 1)) + [(b"eth", 70), (b"et", 68), (b"ethh", 68)]
        rng.shuffle(remote)
        best = {}
        for name, version in local:
            if (name, version) in remote and version > best.get(name, -1):
                best[name] = version
        shared = []
        offset = 16
        for name in sorted(best):
            shared.append((local.index((name, best[name])), best[name], offset, counts[(name, best[name])]))
            offset += counts[(name, best[name])]
        rows.append(
            "    (&[%s], &[%s], &[%s]),\n"
            % (
                "".join('("%s", %d, %d), ' % (n.hex(), v, counts[(n, v)]) for n, v in local),
                "".join('("%s", %d), ' % (n.hex(), v) for n, v in remote),
                "".join("(%d, %d, %d, %d), " % entry for entry in shared),
            )
        )
    out.append(
        "pub const NEGOTIATIONS: &[(&[(&str, u64, u64)], &[(&str, u64)], &[(usize, u64, u64, u64)])] = &[\n%s];\n"
        % "".join(rows)
    )

    aes_secret, mac_secret, seed_out, seed_in = (rng.randbytes(32) for _ in range(4))
    sender = Direction(aes_secret, mac_secret, seed_out)
    rows = []
    for message_id, data in [(16, rng.randbytes(300)), (0x21, b""), (2, oracle.rlp([])), (0x7F, bytes(5000))]:
        wire = sender.frame(oracle.rlp(message_id) + literal_snappy(data))
        rows.append('    (%d, b"%s", b"%s"),\n' % (message_id, data.hex(), wire.hex()))
    out.append(oracle.rust_hex("SNAPPY_AES_SECRET", aes_secret))
    out.append(oracle.rust_hex("SNAPPY_MAC_SECRET", mac_secret))
    out.append(oracle.rust_hex("SNAPPY_MAC_SEED", seed_out))
    out.append("pub const SNAPPY_FRAMES: &[(u64, &[u8], &[u8])] = &[\n%s];\n" % "".join(rows))

    with open(os.path.join(os.path.dirname(HERE), "src", "vectors.rs"), "w") as handle:
        handle.write("".join(out))


main()
