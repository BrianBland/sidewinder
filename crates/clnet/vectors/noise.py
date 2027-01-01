import hashlib
import hmac
import os
import random
import struct
import subprocess
import tempfile

P = 2**255 - 19
A24 = 121665


def clamp(secret):
    scalar = bytearray(secret)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return int.from_bytes(scalar, "little")


def x25519(secret, point):
    k = clamp(secret)
    u = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 7)


def chacha_block(key, counter, nonce):
    state = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    work = list(state)
    for _ in range(10):
        quarter(work, 0, 4, 8, 12)
        quarter(work, 1, 5, 9, 13)
        quarter(work, 2, 6, 10, 14)
        quarter(work, 3, 7, 11, 15)
        quarter(work, 0, 5, 10, 15)
        quarter(work, 1, 6, 11, 12)
        quarter(work, 2, 7, 8, 13)
        quarter(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w + s) & 0xFFFFFFFF for w, s in zip(work, state)])


def chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha_block(key, counter + offset // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[offset:offset + 64], block))
    return bytes(out)


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        acc = (acc + int.from_bytes(chunk + b"\x01", "little")) * r % (2**130 - 5)
    return ((acc + s) & (2**128 - 1)).to_bytes(16, "little")


def pad16(data):
    return b"\x00" * (-len(data) % 16)


def aead_seal(key, nonce, aad, plaintext):
    mac_key = chacha_block(key, 0, nonce)[:32]
    ciphertext = chacha_xor(key, 1, nonce, plaintext)
    mac_data = aad + pad16(aad) + ciphertext + pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    return ciphertext + poly1305(mac_key, mac_data)


def openssl(args, stdin=b""):
    return subprocess.run(["openssl"] + args, input=stdin, capture_output=True, check=True).stdout


def self_check():
    rng = random.Random(1)
    with tempfile.TemporaryDirectory() as work:
        for _ in range(4):
            secret = rng.randbytes(32)
            peer_secret = rng.randbytes(32)
            peer_public = x25519(peer_secret, BASE)
            private_path = os.path.join(work, "private.der")
            public_path = os.path.join(work, "public.der")
            with open(private_path, "wb") as handle:
                handle.write(bytes.fromhex("302e020100300506032b656e04220420") + secret)
            with open(public_path, "wb") as handle:
                handle.write(bytes.fromhex("302a300506032b656e032100") + peer_public)
            shared = openssl(["pkeyutl", "-derive", "-keyform", "DER", "-inkey", private_path, "-peerform", "DER", "-peerkey", public_path])
            if shared != x25519(secret, peer_public):
                raise SystemExit("x25519 disagrees with openssl")
            derived_public = openssl(["pkey", "-inform", "DER", "-in", private_path, "-pubout", "-outform", "DER"])
            if derived_public[-32:] != x25519(secret, BASE):
                raise SystemExit("x25519 base disagrees with openssl")
        for size in [0, 1, 63, 64, 65, 300]:
            key = rng.randbytes(32)
            nonce = rng.randbytes(12)
            counter = rng.randrange(0, 2**31)
            data = rng.randbytes(size)
            iv = struct.pack("<I", counter) + nonce
            expected = openssl(["enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex()], data)
            if expected != chacha_xor(key, counter, nonce, data):
                raise SystemExit("chacha20 disagrees with openssl")
        for size in [0, 1, 15, 16, 17, 32, 300]:
            key = rng.randbytes(32)
            data = rng.randbytes(size)
            path = os.path.join(work, "message.bin")
            with open(path, "wb") as handle:
                handle.write(data)
            expected = openssl(["mac", "-binary", "-macopt", "hexkey:" + key.hex(), "-in", path, "POLY1305"])
            if expected != poly1305(key, data):
                raise SystemExit("poly1305 disagrees with openssl")


def hkdf2(chaining, material):
    temp = hmac.new(chaining, material, hashlib.sha256).digest()
    first = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    second = hmac.new(temp, first + b"\x02", hashlib.sha256).digest()
    return first, second


class Symmetric:
    def __init__(self):
        name = b"Noise_XX_25519_ChaChaPoly_SHA256"
        assert len(name) == 32
        self.h = name
        self.ck = name
        self.k = None
        self.n = 0
        self.mix_hash(b"")

    def mix_hash(self, data):
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, material):
        self.ck, self.k = hkdf2(self.ck, material)
        self.n = 0

    def encrypt_and_hash(self, plaintext):
        if self.k is None:
            self.mix_hash(plaintext)
            return plaintext
        nonce = b"\x00" * 4 + struct.pack("<Q", self.n)
        ciphertext = aead_seal(self.k, nonce, self.h, plaintext)
        self.n += 1
        self.mix_hash(ciphertext)
        return ciphertext


def frame(body):
    assert len(body) <= 65535
    return struct.pack(">H", len(body)) + body


def transport(key, counter, plaintext):
    return frame(aead_seal(key, b"\x00" * 4 + struct.pack("<Q", counter), b"", plaintext))


def handshake(initiator_static, initiator_ephemeral, responder_static, responder_ephemeral, initiator_payload, responder_payload):
    state = Symmetric()
    ie = x25519(initiator_ephemeral, BASE)
    re = x25519(responder_ephemeral, BASE)
    istatic = x25519(initiator_static, BASE)
    rstatic = x25519(responder_static, BASE)
    state.mix_hash(ie)
    first = ie + state.encrypt_and_hash(b"")
    state.mix_hash(re)
    second = re
    state.mix_key(x25519(responder_ephemeral, ie))
    second += state.encrypt_and_hash(rstatic)
    state.mix_key(x25519(responder_static, ie))
    second += state.encrypt_and_hash(responder_payload)
    third = state.encrypt_and_hash(istatic)
    state.mix_key(x25519(initiator_static, re))
    third += state.encrypt_and_hash(initiator_payload)
    to_responder_key, to_initiator_key = hkdf2(state.ck, b"")
    return frame(first), frame(second), frame(third), istatic, rstatic, to_responder_key, to_initiator_key, state.h


def varint(value):
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def bytes_field(number, data):
    return varint((number << 3) | 2) + varint(len(data)) + data


def der_integer(value):
    body = value.to_bytes((value.bit_length() + 8) // 8 or 1, "big")
    return b"\x02" + bytes([len(body)]) + body


def der_signature(r, s):
    body = der_integer(r) + der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


def payload(rng, with_extensions):
    key = b"\x08\x02\x12\x21" + bytes([rng.choice([2, 3])]) + rng.randbytes(32)
    signature = der_signature(rng.getrandbits(256), rng.getrandbits(255))
    encoded = bytes_field(1, key) + bytes_field(2, signature)
    muxers = []
    if with_extensions:
        muxers = [b"/yamux/1.0.0", b"/mplex/6.7.0"]
        extensions = b"".join(bytes_field(2, m) for m in muxers)
        encoded += bytes_field(4, extensions)
    return encoded, key, signature, muxers


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def rust_array(data):
    return "[" + ", ".join(str(b) for b in data) + "]"


def main():
    self_check()
    rng = random.Random(8453)
    lines = []
    lines.append("pub struct HandshakeCase {")
    for name in ["initiator_static", "initiator_ephemeral", "responder_static", "responder_ephemeral", "initiator_static_public",
                 "responder_static_public", "to_responder_key", "to_initiator_key", "handshake_hash"]:
        lines.append(f"    pub {name}: [u8; 32],")
    for name in ["initiator_payload", "responder_payload", "first", "second", "third"]:
        lines.append(f"    pub {name}: &'static [u8],")
    lines.append("    pub to_responder: &'static [(&'static [u8], &'static [u8])],")
    lines.append("    pub to_initiator: &'static [(&'static [u8], &'static [u8])],")
    lines.append("}")
    lines.append("")
    lines.append("pub const HANDSHAKES: &[HandshakeCase] = &[")
    payloads = []
    for index in range(6):
        secrets = [rng.randbytes(32) for _ in range(4)]
        ipayload, ikey, isig, imux = payload(rng, index % 2 == 1)
        rpayload, rkey, rsig, rmux = payload(rng, index % 3 == 0)
        if index == 4:
            ipayload = b""
            rpayload = rng.randbytes(1500)
        else:
            payloads.append((ipayload, ikey, isig, imux))
            payloads.append((rpayload, rkey, rsig, rmux))
        first, second, third, istatic, rstatic, k1, k2, h = handshake(secrets[0], secrets[1], secrets[2], secrets[3], ipayload, rpayload)
        lines.append("    HandshakeCase {")
        for name, value in [("initiator_static", secrets[0]), ("initiator_ephemeral", secrets[1]), ("responder_static", secrets[2]),
                            ("responder_ephemeral", secrets[3]), ("initiator_static_public", istatic), ("responder_static_public", rstatic),
                            ("to_responder_key", k1), ("to_initiator_key", k2), ("handshake_hash", h)]:
            lines.append(f"        {name}: {rust_array(value)},")
        for name, value in [("initiator_payload", ipayload), ("responder_payload", rpayload), ("first", first), ("second", second), ("third", third)]:
            lines.append(f"        {name}: {rust_bytes(value)},")
        for name, key in [("to_responder", k1), ("to_initiator", k2)]:
            messages = [rng.randbytes(size) for size in [0, 1, 12, 64, 1000]]
            pairs = ", ".join(f"({rust_bytes(m)}, {rust_bytes(transport(key, n, m))})" for n, m in enumerate(messages))
            lines.append(f"        {name}: &[{pairs}],")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    lines.append("pub const PAYLOADS: &[(&[u8], &[u8], &[u8], &[&[u8]])] = &[")
    for encoded, key, signature, muxers in payloads:
        lines.append(f"    ({rust_bytes(encoded)}, {rust_bytes(key)}, {rust_bytes(signature)}, &[{', '.join(rust_bytes(m) for m in muxers)}]),")
    lines.append("];")
    lines.append("")
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    scalars = [1, 0x7F, 0x80, 0xFF, 0x100, 2**255 - 1, 2**255, order - 1, 2**248 - 1, 2**247]
    for _ in range(12):
        scalars.append(rng.getrandbits(rng.choice([256, 255, 248, 200, 9])) or 1)
    lines.append("pub const DER_SIGNATURES: &[([u8; 64], &[u8])] = &[")
    for index in range(len(scalars)):
        r = scalars[index]
        s = scalars[(index * 7 + 3) % len(scalars)]
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        lines.append(f"    ({rust_array(raw)}, {rust_bytes(der_signature(r, s))}),")
    lines.append("];")
    lines.append("")
    one = der_integer(1)
    malformed = [
        b"",
        b"\x30",
        b"\x31\x06" + one + one,
        b"\x30\x07" + one + one,
        b"\x30\x05" + one + one,
        b"\x30\x06" + one + one + b"\x00",
        b"\x30\x06\x03\x01\x01" + one,
        b"\x30\x07\x02\x02\x00\x01" + one,
        b"\x30\x06\x02\x01\x80" + one,
        b"\x30\x05\x02\x00" + one,
        b"\x30\x06\x02\x01\x00" + one,
        b"\x30\x06" + one + b"\x02\x01\x00",
        b"\x30\x81\x06" + one + one,
        b"\x30\x27\x02\x22\x00\x01" + b"\x00" * 32 + one,
        b"\x30\x26\x02\x21\x01" + b"\x00" * 32 + one,
        b"\x30\x03" + one,
    ]
    lines.append("pub const DER_MALFORMED: &[&[u8]] = &[" + ", ".join(rust_bytes(m) for m in malformed) + "];")
    lines.append("")
    static_public = x25519(bytes(range(32)), BASE)
    message = b"noise-libp2p-static-key:" + static_public
    lines.append(f"pub const SIGNING_STATIC_PUBLIC: [u8; 32] = {rust_array(static_public)};")
    lines.append(f"pub const SIGNING_MESSAGE: &[u8] = {rust_bytes(message)};")
    lines.append(f"pub const SIGNING_DIGEST: [u8; 32] = {rust_array(hashlib.sha256(message).digest())};")
    cast = os.path.expanduser(os.environ.get("CAST", "~/.foundry/bin/cast"))
    identity_rows = []
    for index in range(4):
        secret = hashlib.sha256(b"sidewinder-noise-identity" + bytes([index])).digest()
        static_public = x25519(hashlib.sha256(b"sidewinder-noise-static" + bytes([index])).digest(), BASE)
        digest = hashlib.sha256(b"noise-libp2p-static-key:" + static_public).digest()
        signature = bytes.fromhex(subprocess.run([cast, "wallet", "sign", "--no-hash", "--private-key", "0x" + secret.hex(), "0x" + digest.hex()], capture_output=True, check=True, text=True).stdout.strip()[2:])
        uncompressed = bytes.fromhex(subprocess.run([cast, "wallet", "public-key", "--private-key", "0x" + secret.hex()], capture_output=True, check=True, text=True).stdout.strip()[2:])
        compressed = bytes([2 + (uncompressed[63] & 1)]) + uncompressed[:32]
        key_protobuf = varint(8) + varint(2) + bytes_field(2, compressed)
        r = int.from_bytes(signature[:32], "big")
        s_value = int.from_bytes(signature[32:64], "big")
        body = bytes_field(1, key_protobuf) + bytes_field(2, der_signature(r, s_value))
        identity_rows.append(f"    ({rust_array(secret)}, {rust_array(static_public)}, {rust_bytes(key_protobuf)}, {rust_bytes(body)}),")
    lines.append("pub const IDENTITY_CASES: &[([u8; 32], [u8; 32], &[u8], &[u8])] = &[")
    lines.extend(identity_rows)
    lines.append("];")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "noise_vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
