import base64
import hashlib
import hmac
import subprocess

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

KECCAK_ROUND_CONSTANTS = []
KECCAK_ROTATIONS = [[0] * 5 for _ in range(5)]


def keccak_setup():
    register = 1
    for _ in range(24):
        constant = 0
        for bit in range(7):
            if register & 1:
                constant |= 1 << ((1 << bit) - 1)
            register <<= 1
            if register & 0x100:
                register ^= 0x171
        KECCAK_ROUND_CONSTANTS.append(constant)
    x, y = 1, 0
    for step in range(24):
        KECCAK_ROTATIONS[x][y] = ((step + 1) * (step + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5


keccak_setup()


def rotate(value, amount):
    amount %= 64
    return ((value << amount) | (value >> (64 - amount))) & 0xFFFFFFFFFFFFFFFF


def keccak_f(lanes):
    for constant in KECCAK_ROUND_CONSTANTS:
        parity = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        for x in range(5):
            mix = parity[(x - 1) % 5] ^ rotate(parity[(x + 1) % 5], 1)
            for y in range(5):
                lanes[x][y] ^= mix
        moved = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                moved[y][(2 * x + 3 * y) % 5] = rotate(lanes[x][y], KECCAK_ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                lanes[x][y] = moved[x][y] ^ ((~moved[(x + 1) % 5][y]) & moved[(x + 2) % 5][y])
        lanes[0][0] ^= constant
    return lanes


def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        for index in range(rate // 8):
            word = int.from_bytes(padded[offset + 8 * index:offset + 8 * index + 8], "little")
            lanes[index % 5][index // 5] ^= word
        lanes = keccak_f(lanes)
    out = b""
    for index in range(4):
        out += lanes[index % 5][index // 5].to_bytes(8, "little")
    return out


def cast_keccak(data):
    result = subprocess.run(["cast", "keccak", "0x" + data.hex()], check=True, capture_output=True)
    return bytes.fromhex(result.stdout.decode().strip()[2:])


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def point_multiply(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def lift_x(x, odd):
    if x >= P:
        return None
    square = (pow(x, 3, P) + 7) % P
    y = pow(square, (P + 1) // 4, P)
    if y * y % P != square:
        return None
    if (y & 1) != (1 if odd else 0):
        y = P - y
    return (x, y)


def decompress(data):
    if len(data) != 33 or data[0] not in (2, 3):
        return None
    return lift_x(int.from_bytes(data[1:], "big"), data[0] == 3)


def compress(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def uncompressed(point):
    return point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def public_point(secret):
    return point_multiply(int.from_bytes(secret, "big"), G)


def node_id_of(point):
    return keccak256(uncompressed(point))


def ecdh_compressed(secret, point):
    return compress(point_multiply(int.from_bytes(secret, "big"), point))


def rfc6979_nonce(secret, digest):
    v = b"\x01" * 32
    k = b"\x00" * 32
    reduced = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    k = hmac.new(k, v + b"\x00" + secret + reduced, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + secret + reduced, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(secret, digest, high_s=False):
    d = int.from_bytes(secret, "big")
    z = int.from_bytes(digest, "big")
    k = rfc6979_nonce(secret, digest)
    r = point_multiply(k, G)[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    if (s > N // 2) != high_s:
        s = N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(point, digest, signature):
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(digest, "big")
    inverse = pow(s, -1, N)
    combined = point_add(point_multiply(z * inverse % N, G), point_multiply(r * inverse % N, point))
    return combined is not None and combined[0] % N == r


def hkdf(salt, ikm, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        out += previous
        counter += 1
    return out[:length]


def openssl(arguments, data):
    return subprocess.run(["openssl"] + arguments, input=data, check=True, capture_output=True).stdout


def aes_ecb(key, blocks):
    out = openssl(["enc", "-aes-128-ecb", "-nopad", "-K", key.hex()], blocks)
    assert len(out) == len(blocks)
    return out


def aes_ctr(key, iv, data):
    if len(data) == 0:
        return b""
    out = openssl(["enc", "-aes-128-ctr", "-K", key.hex(), "-iv", iv.hex()], data)
    assert len(out) == len(data)
    return out


def gcm_multiply(x, y):
    z = 0
    v = y
    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            z ^= v
        v = (v >> 1) ^ ((0xE1 << 120) if v & 1 else 0)
    return z


def gcm_parts(key, nonce, aad, ciphertext, block_count):
    counters = bytes(16)
    for index in range(block_count + 1):
        counters += nonce + (index + 1).to_bytes(4, "big")
    pads = aes_ecb(key, counters)
    h = int.from_bytes(pads[:16], "big")

    def padded(data):
        return data + bytes((16 - len(data) % 16) % 16)

    material = padded(aad) + padded(ciphertext)
    material += (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(8, "big")
    y = 0
    for offset in range(0, len(material), 16):
        y = gcm_multiply(y ^ int.from_bytes(material[offset:offset + 16], "big"), h)
    tag = bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), pads[16:32]))
    return tag, pads[32:]


def gcm_seal(key, nonce, plaintext, aad):
    block_count = (len(plaintext) + 15) // 16
    _, keystream = gcm_parts(key, nonce, aad, b"", block_count)
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
    tag, _ = gcm_parts(key, nonce, aad, ciphertext, 0)
    return ciphertext + tag


def gcm_open(key, nonce, sealed, aad):
    if len(sealed) < 16:
        return None
    ciphertext, tag = sealed[:-16], sealed[-16:]
    expected, keystream = gcm_parts(key, nonce, aad, ciphertext, (len(ciphertext) + 15) // 16)
    if expected != tag:
        return None
    return bytes(a ^ b for a, b in zip(ciphertext, keystream))


def rlp_length(length, offset):
    if length < 56:
        return bytes([offset + length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(encoded)]) + encoded


def rlp_encode(item):
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big")
    if isinstance(item, (bytes, bytearray)):
        if len(item) == 1 and item[0] < 0x80:
            return bytes(item)
        return rlp_length(len(item), 0x80) + bytes(item)
    payload = b"".join(rlp_encode(child) for child in item)
    return rlp_length(len(payload), 0xC0) + payload


class Raw:
    def __init__(self, encoded):
        self.encoded = encoded


def rlp_encode_mixed(item):
    if isinstance(item, Raw):
        return item.encoded
    if isinstance(item, list):
        payload = b"".join(rlp_encode_mixed(child) for child in item)
        return rlp_length(len(payload), 0xC0) + payload
    return rlp_encode(item)


def rlp_decode_at(data, at):
    first = data[at]
    if first < 0x80:
        return data[at:at + 1], at + 1
    if first < 0xB8:
        end = at + 1 + first - 0x80
        return data[at + 1:end], end
    if first < 0xC0:
        width = first - 0xB7
        length = int.from_bytes(data[at + 1:at + 1 + width], "big")
        start = at + 1 + width
        return data[start:start + length], start + length
    if first < 0xF8:
        start = at + 1
        end = start + first - 0xC0
    else:
        width = first - 0xF7
        length = int.from_bytes(data[at + 1:at + 1 + width], "big")
        start = at + 1 + width
        end = start + length
    assert end <= len(data)
    items = []
    while start < end:
        item, start = rlp_decode_at(data, start)
        items.append(item)
    assert start == end
    return items, end


def rlp_decode(data):
    item, end = rlp_decode_at(data, 0)
    assert end == len(data)
    return item


def enr_text_to_raw(text):
    assert text.startswith("enr:")
    body = text[4:]
    return base64.urlsafe_b64decode(body + "=" * ((4 - len(body) % 4) % 4))


def enr_raw_to_text(raw):
    return "enr:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def enr_content(seq, pairs):
    content = [seq]
    for key, value in pairs:
        content.append(key)
        content.append(value)
    return content


def enr_sign(secret, seq, pairs, sort=True, high_s=False):
    full = list(pairs) + [(b"id", b"v4"), (b"secp256k1", compress(public_point(secret)))]
    if sort:
        full.sort(key=lambda pair: pair[0])
    content = enr_content(seq, full)
    signature = ecdsa_sign(secret, keccak256(rlp_encode_mixed(content)), high_s)
    return rlp_encode_mixed([signature] + content)


def enr_parse(raw):
    items = rlp_decode(raw)
    assert isinstance(items, list) and len(items) % 2 == 0 and len(raw) <= 300
    signature = items[0]
    seq = int.from_bytes(items[1], "big")
    pairs = {}
    order = []
    for index in range(2, len(items), 2):
        pairs[bytes(items[index])] = items[index + 1]
        order.append(bytes(items[index]))
    assert order == sorted(set(order))
    assert pairs[b"id"] == b"v4"
    point = decompress(pairs[b"secp256k1"])
    content_payload = b"".join(rlp_encode(item) for item in items[1:])
    digest = keccak256(rlp_length(len(content_payload), 0xC0) + content_payload)
    assert ecdsa_verify(point, digest, signature)
    assert int.from_bytes(signature[32:], "big") <= N // 2
    return {"seq": seq, "pairs": pairs, "point": point, "node_id": node_id_of(point), "raw": raw}


def header_bytes(protocol, flag, nonce, authdata):
    return protocol + b"\x00\x01" + bytes([flag]) + nonce + len(authdata).to_bytes(2, "big") + authdata


def assemble(dest_id, iv, header, message):
    return iv + aes_ctr(dest_id[:16], iv, header) + message


def unmask(dest_id, packet):
    iv = packet[:16]
    clear = aes_ctr(dest_id[:16], iv, packet[16:])
    authdata_size = int.from_bytes(clear[21:23], "big")
    header = clear[:23 + authdata_size]
    return iv, header, packet[16 + len(header):]


def message_packet(protocol, src_id, dest_id, iv, nonce, key, plaintext):
    header = header_bytes(protocol, 0, nonce, src_id)
    return assemble(dest_id, iv, header, gcm_seal(key, nonce, plaintext, iv + header))


def whoareyou_packet(protocol, dest_id, iv, request_nonce, id_nonce, enr_seq):
    header = header_bytes(protocol, 1, request_nonce, id_nonce + enr_seq.to_bytes(8, "big"))
    return assemble(dest_id, iv, header, b""), iv + header


def session_keys(shared, challenge_data, initiator_id, recipient_id):
    info = b"discovery v5 key agreement" + initiator_id + recipient_id
    data = hkdf(challenge_data, shared, info, 32)
    return data[:16], data[16:]


def id_signature_digest(challenge_data, ephemeral_pubkey, recipient_id):
    return hashlib.sha256(b"discovery v5 identity proof" + challenge_data + ephemeral_pubkey + recipient_id).digest()


def handshake_packet(protocol, src_secret, dest_point, iv, nonce, challenge_data, ephemeral_secret, record, plaintext):
    src_id = node_id_of(public_point(src_secret))
    dest_id = node_id_of(dest_point)
    ephemeral_pubkey = compress(public_point(ephemeral_secret))
    shared = ecdh_compressed(ephemeral_secret, dest_point)
    initiator_key, recipient_key = session_keys(shared, challenge_data, src_id, dest_id)
    signature = ecdsa_sign(src_secret, id_signature_digest(challenge_data, ephemeral_pubkey, dest_id))
    authdata = src_id + bytes([64, 33]) + signature + ephemeral_pubkey + record
    header = header_bytes(protocol, 2, nonce, authdata)
    packet = assemble(dest_id, iv, header, gcm_seal(initiator_key, nonce, plaintext, iv + header))
    return packet, initiator_key, recipient_key
