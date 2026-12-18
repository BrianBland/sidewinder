import hashlib
import hmac
import os
import shutil
import subprocess

MATERIAL_BYTES = 1200
KEY_LENGTHS = [0, 1, 20, 31, 32, 33, 55, 56, 63, 64, 65, 100, 127, 128, 129, 200, 300]
MESSAGE_LENGTHS = [0, 1, 8, 31, 32, 33, 50, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 200, 300, 1200]
HKDF_OUTPUT_BYTES = 100
HKDF_MAX_OUTPUT_BYTES = 255 * 32
HKDF_SHAPES = [
    (0, 0, 0),
    (0, 22, 0),
    (13, 22, 10),
    (32, 32, 0),
    (32, 0, 0),
    (32, 64, 0),
    (80, 80, 80),
    (64, 32, 1),
    (65, 33, 300),
    (200, 1200, 55),
    (0, 32, 64),
]


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/hmac/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def hkdf_extract(salt, ikm):
    return mac(salt, ikm)


def hkdf_expand(prk, info, length):
    assert length <= HKDF_MAX_OUTPUT_BYTES
    out = b""
    previous = b""
    counter = 1
    while len(out) < length:
        previous = mac(prk, previous + info + bytes([counter]))
        out += previous
        counter += 1
    return out[:length]


def openssl_hkdf(salt, ikm, info, length):
    command = [
        "openssl", "kdf", "-binary", "-keylen", str(length),
        "-kdfopt", "digest:SHA256",
        "-kdfopt", "hexkey:" + ikm.hex(),
        "-kdfopt", "hexsalt:" + salt.hex(),
        "-kdfopt", "hexinfo:" + info.hex(),
        "HKDF",
    ]
    return subprocess.run(command, check=True, capture_output=True).stdout


def cross_check_with_openssl(salt, ikm, info, length, expected):
    if shutil.which("openssl") is None:
        return
    if len(ikm) == 0 or len(info) == 0 or len(salt) == 0:
        return
    assert openssl_hkdf(salt, ikm, info, length) == expected


def byte_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def wrapped_byte_array(data, indent):
    lines = []
    for start in range(0, len(data), 16):
        lines.append(indent + ", ".join("0x%02x" % b for b in data[start:start + 16]) + ",")
    return "\n".join(lines)


def main():
    key_material = stream(b"key", MATERIAL_BYTES)
    message_material = stream(b"message", MATERIAL_BYTES)
    info_material = stream(b"info", MATERIAL_BYTES)

    out = []
    for name, data in [("KEY_MATERIAL", key_material), ("MESSAGE_MATERIAL", message_material), ("INFO_MATERIAL", info_material)]:
        out.append("pub const %s: [u8; %d] = [" % (name, MATERIAL_BYTES))
        out.append(wrapped_byte_array(data, "    "))
        out.append("];")
        out.append("")

    out.append("pub const CASES: &[(usize, usize, [u8; 32])] = &[")
    for key_length in KEY_LENGTHS:
        for message_length in MESSAGE_LENGTHS:
            digest = mac(key_material[:key_length], message_material[:message_length])
            out.append("    (%d, %d, %s)," % (key_length, message_length, byte_array(digest)))
    out.append("];")
    out.append("")

    out.append("pub const HKDF_OUTPUT_BYTES: usize = %d;" % HKDF_OUTPUT_BYTES)
    out.append("pub const HKDF_CASES: &[(usize, usize, usize, [u8; 32], [u8; %d])] = &[" % HKDF_OUTPUT_BYTES)
    for salt_length, ikm_length, info_length in HKDF_SHAPES:
        salt = key_material[:salt_length]
        ikm = message_material[:ikm_length]
        info = info_material[:info_length]
        prk = hkdf_extract(salt, ikm)
        okm = hkdf_expand(prk, info, HKDF_OUTPUT_BYTES)
        cross_check_with_openssl(salt, ikm, info, HKDF_OUTPUT_BYTES, okm)
        out.append("    (%d, %d, %d, %s, %s)," % (salt_length, ikm_length, info_length, byte_array(prk), byte_array(okm)))
    out.append("];")
    out.append("")

    long_salt = key_material[:32]
    long_ikm = message_material[:32]
    long_info = info_material[:17]
    long_okm = hkdf_expand(hkdf_extract(long_salt, long_ikm), long_info, HKDF_MAX_OUTPUT_BYTES)
    cross_check_with_openssl(long_salt, long_ikm, long_info, HKDF_MAX_OUTPUT_BYTES, long_okm)
    out.append("pub const HKDF_LONG_SALT_BYTES: usize = 32;")
    out.append("pub const HKDF_LONG_KEY_BYTES: usize = 32;")
    out.append("pub const HKDF_LONG_INFO_BYTES: usize = 17;")
    out.append("pub const HKDF_LONG_OUTPUT_BYTES: usize = %d;" % HKDF_MAX_OUTPUT_BYTES)
    out.append("pub const HKDF_LONG_OUTPUT_SHA256: [u8; 32] = %s;" % byte_array(hashlib.sha256(long_okm).digest()))
    out.append("pub const HKDF_LONG_OUTPUT_TAIL: [u8; 32] = %s;" % byte_array(long_okm[-32:]))
    out.append("")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(target, "w") as handle:
        handle.write("\n".join(out))


main()
