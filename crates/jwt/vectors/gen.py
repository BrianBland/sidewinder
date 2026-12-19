import base64
import hashlib
import hmac
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
NOW = 1797638400
OUTCOMES = ["Ok", "Malformed", "BadEncoding", "BadHeader", "UnsupportedAlgorithm", "BadSignature", "BadClaims", "StaleIat", "Expired"]
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/jwt/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


SECRET = stream(b"secret", 32)
OTHER_SECRET = stream(b"other-secret", 32)


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def strict_decode(text):
    if any(chr(byte) not in ALPHABET for byte in text):
        return None
    if len(text) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    if encode(raw) != text:
        return None
    return raw


def sign(secret, signing_input, digest=hashlib.sha256):
    return hmac.new(secret, signing_input, digest).digest()


def token(header, claims, secret=SECRET, digest=hashlib.sha256):
    header_text = header if isinstance(header, bytes) else json.dumps(header, separators=(",", ":")).encode()
    claims_text = claims if isinstance(claims, bytes) else json.dumps(claims, separators=(",", ":")).encode()
    signing_input = encode(header_text) + b"." + encode(claims_text)
    return signing_input + b"." + encode(sign(secret, signing_input, digest))


def whole(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64


def reference(secret, text, now):
    if len(text) > 2048:
        return "Malformed"
    parts = text.split(b".")
    if len(parts) != 3:
        return "Malformed"
    header_raw = strict_decode(parts[0])
    if header_raw is None:
        return "BadEncoding"
    try:
        header = json.loads(header_raw)
    except ValueError:
        return "BadHeader"
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return "BadHeader"
    if header["alg"] != "HS256":
        return "UnsupportedAlgorithm"
    signature = strict_decode(parts[2])
    if signature is None:
        return "BadEncoding"
    if not hmac.compare_digest(signature, sign(secret, parts[0] + b"." + parts[1])):
        return "BadSignature"
    claims_raw = strict_decode(parts[1])
    if claims_raw is None:
        return "BadEncoding"
    try:
        claims = json.loads(claims_raw, parse_float=lambda text: ("float", text))
    except ValueError:
        return "BadClaims"
    if not isinstance(claims, dict) or not whole(claims.get("iat")):
        return "BadClaims"
    exp = claims.get("exp")
    if exp is not None and not whole(exp):
        return "BadClaims"
    if abs(now - claims["iat"]) > 60:
        return "StaleIat"
    if exp is not None and exp + 60 < now:
        return "Expired"
    return "Ok"


def rust_bytes(data):
    out = ['b"']
    for byte in data:
        if byte == 0x22 or byte == 0x5C:
            out.append("\\" + chr(byte))
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append("\\x%02x" % byte)
    out.append('"')
    return "".join(out)


def rust_array(data):
    return "[" + ", ".join("0x%02x" % byte for byte in data) + "]"


def main():
    standard = {"typ": "JWT", "alg": "HS256"}
    tokens = []
    for offset in [-3600, -61, -60, -59, -1, 0, 1, 59, 60, 61, 3600]:
        tokens.append(token(standard, {"iat": NOW + offset}))
    for exp_offset in [-3600, -61, -60, -59, 0, 3600]:
        tokens.append(token(standard, {"iat": NOW, "exp": NOW + exp_offset}))
    tokens.append(token(standard, {"iat": NOW - 30, "exp": NOW - 61}))
    tokens.append(token(standard, {"iat": NOW + 61, "exp": NOW - 61}))
    tokens.append(token({"alg": "HS256"}, {"iat": NOW}))
    tokens.append(token({"alg": "HS256", "typ": "JWT", "kid": "x"}, {"iat": NOW, "id": "cl", "clv": "1.0"}))
    tokens.append(token(b'{ "alg" : "HS\\u0032\\u00356" }', b'{ "iat" : %d }' % NOW))
    tokens.append(token(standard, {"iat": NOW}, OTHER_SECRET))
    tokens.append(token({"typ": "JWT", "alg": "HS384"}, {"iat": NOW}, SECRET, hashlib.sha384))
    tokens.append(token({"typ": "JWT", "alg": "HS512"}, {"iat": NOW}, SECRET, hashlib.sha512))
    tokens.append(token({"typ": "JWT", "alg": "none"}, {"iat": NOW}))
    tokens.append(token({"typ": "JWT", "alg": "hs256"}, {"iat": NOW}))
    tokens.append(token({"typ": "JWT"}, {"iat": NOW}))
    tokens.append(token({"typ": "JWT", "alg": 256}, {"iat": NOW}))
    tokens.append(token(b"[]", {"iat": NOW}))
    tokens.append(token(b"not json", {"iat": NOW}))
    tokens.append(token(standard, {}))
    tokens.append(token(standard, {"iat": str(NOW)}))
    tokens.append(token(standard, b'{"iat":%d.0}' % NOW))
    tokens.append(token(standard, b'{"iat":-%d}' % NOW))
    tokens.append(token(standard, b'{"iat":18446744073709551615}'))
    tokens.append(token(standard, b'{"iat":18446744073709551616}'))
    tokens.append(token(standard, {"iat": NOW, "exp": "soon"}))
    tokens.append(token(standard, {"iat": NOW, "exp": None}))
    tokens.append(token(standard, b"[1]"))
    tokens.append(token(standard, b'{"iat":'))
    good = token(standard, {"iat": NOW})
    head, claims, signature = good.split(b".")
    tokens.append(head + b"." + claims)
    tokens.append(good + b".")
    tokens.append(good + b".abc")
    tokens.append(b"")
    tokens.append(b"..")
    tokens.append(head + b"." + claims + b".")
    tokens.append(good + b"=")
    tokens.append(head + b"=." + claims + b"." + signature)
    tokens.append(head + b"." + claims + b"." + signature[:-1])
    tokens.append(head + b"." + claims + b"." + signature[:-2])
    tokens.append(head + b"." + claims + b"." + signature[:-1] + ALPHABET[(ALPHABET.index(chr(signature[-1])) + 1) % 64].encode())
    tokens.append(head + b"." + claims + b"." + signature.replace(b"-", b"+").replace(b"_", b"/"))
    flipped = bytearray(strict_decode(signature))
    flipped[31] ^= 1
    tokens.append(head + b"." + claims + b"." + encode(bytes(flipped)))
    flipped[31] ^= 1
    flipped[0] ^= 0x80
    tokens.append(head + b"." + claims + b"." + encode(bytes(flipped)))
    forged_claims = encode(json.dumps({"iat": NOW + 1}, separators=(",", ":")).encode())
    tokens.append(head + b"." + forged_claims + b"." + signature)
    tokens.append(head + b"." + claims + b"." + encode(strict_decode(signature) + b"\x00"))
    tokens.append(head + b" ." + claims + b"." + signature)
    tokens.append(token(standard, {"iat": NOW, "pad": "x" * 1900}))
    tokens.append(token(standard, {"iat": NOW, "pad": "x" * 1400}))
    rows = []
    seen = set()
    for text in tokens:
        outcome = reference(SECRET, text, NOW)
        seen.add(outcome)
        rows.append((text, OUTCOMES.index(outcome)))
    assert seen == set(OUTCOMES), sorted(set(OUTCOMES) - seen)
    minted = []
    for iat in [0, 1, NOW, 2**32, 2**64 - 1]:
        for secret in [SECRET, OTHER_SECRET, bytes(32)]:
            minted.append((secret, iat, token(standard, {"iat": iat}, secret)))
    codec = []
    for length in list(range(0, 20)) + [31, 32, 33, 64, 255]:
        data = stream(b"codec", length)
        codec.append((data, encode(data)))
    codec.append((b"\xfb\xff\xfe" * 5, encode(b"\xfb\xff\xfe" * 5)))
    hex_secret = SECRET.hex()
    secrets = [
        (hex_secret.encode(), True),
        (b"0x" + hex_secret.encode(), True),
        (b"0X" + hex_secret.upper().encode(), True),
        (b"  0x" + hex_secret.encode() + b"\n", True),
        (hex_secret.encode() + b"\r\n", True),
    ]
    lines = []
    lines.append("pub const NOW: u64 = %d;" % NOW)
    lines.append("pub const SECRET: [u8; 32] = %s;" % rust_array(SECRET))
    lines.append("")
    lines.append("pub const TOKENS: &[(&[u8], u8)] = &[")
    for text, outcome in rows:
        lines.append("    (%s, %d)," % (rust_bytes(text), outcome))
    lines.append("];")
    lines.append("")
    lines.append("pub const MINTED: &[([u8; 32], u64, &[u8])] = &[")
    for secret, iat, text in minted:
        lines.append("    (%s, %d, %s)," % (rust_array(secret), iat, rust_bytes(text)))
    lines.append("];")
    lines.append("")
    lines.append("pub const BASE64URL: &[(&[u8], &[u8])] = &[")
    for data, text in codec:
        lines.append("    (%s, %s)," % (rust_bytes(data), rust_bytes(text)))
    lines.append("];")
    lines.append("")
    lines.append("pub const SECRET_FILES: &[&[u8]] = &[")
    for text, _ in secrets:
        lines.append("    %s," % rust_bytes(text))
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
