import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "vectors.rs")
HEX_CHUNK_DIGITS = 32768
ZSTD = os.environ.get("ZSTD_BIN", "zstd")

WORDS = (
    "block header receipt deposit sequencer batch channel frame span derive "
    "payload engine forkchoice safe unsafe finalized origin epoch attributes "
    "bloom topic address nonce gas limit price priority fee blob calldata"
).split()


def text(seed, size):
    rng = random.Random(seed)
    parts = []
    total = 0
    while total < size:
        word = rng.choice(WORDS)
        if rng.random() < 0.1:
            word = "%x" % rng.getrandbits(rng.choice([16, 64, 160]))
        parts.append(word)
        total += len(word) + 1
    return " ".join(parts).encode()[:size]


def noise(seed, size):
    return random.Random(seed).randbytes(size)


def records(seed, count):
    rng = random.Random(seed)
    out = []
    for index in range(count):
        out.append(
            (
                '{"id":%d,"from":"0x%040x","to":"0x4200000000000000000000000000000000000015",'
                '"kind":"%s","gas":%d,"note":"%s"}'
            )
            % (index, rng.getrandbits(160), rng.choice(WORDS), rng.randrange(21000, 900000), text(rng.random(), 40).decode())
        )
    return [r.encode() for r in out]


def binary(seed, size):
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < size:
        out += (rng.randrange(1 << 20)).to_bytes(32, "big")
        out += bytes(12) + rng.choice([b"\xde\xad" * 10, b"\x42" + bytes(18) + b"\x15", rng.randbytes(20)])
    return bytes(out[:size])


def patchwork(seed, size):
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < size:
        kind = rng.randrange(4)
        length = rng.randrange(1, 40000)
        if kind == 0:
            out += rng.randbytes(length % 3000)
        elif kind == 1:
            out += bytes([rng.randrange(256)]) * length
        elif kind == 2:
            out += text(rng.random(), length)
        else:
            back = rng.randrange(1, len(out) + 1) if out else 1
            start = max(0, len(out) - back)
            out += bytes(out[start : start + length]) or b"\x00"
    return bytes(out[:size])


def run(args, data):
    return subprocess.run([ZSTD, "-q", "-c"] + args, input=data, stdout=subprocess.PIPE, check=True).stdout


def compress(data, args, dictionary=None, known_size=True):
    with tempfile.TemporaryDirectory() as work:
        full = list(args)
        if dictionary is not None:
            path = os.path.join(work, "dictionary")
            open(path, "wb").write(dictionary)
            full += ["-D", path]
        if known_size:
            source = os.path.join(work, "source")
            open(source, "wb").write(data)
            packed = subprocess.run([ZSTD, "-q", "-c"] + full + [source], stdout=subprocess.PIPE, check=True).stdout
        else:
            packed = run(full, data)
        back = subprocess.run([ZSTD, "-q", "-d", "-c"] + (full[-2:] if dictionary is not None else []),
                              input=packed, stdout=subprocess.PIPE, check=True).stdout
        assert back == data
        return packed


def train(samples, size):
    with tempfile.TemporaryDirectory() as work:
        paths = []
        for index, sample in enumerate(samples):
            path = os.path.join(work, "s%05d" % index)
            open(path, "wb").write(sample)
            paths.append(path)
        target = os.path.join(work, "trained")
        subprocess.run([ZSTD, "-q", "--train", "--maxdict=%d" % size, "-o", target] + paths, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return open(target, "rb").read()


def skippable(payload, nibble):
    return (0x184D2A50 + nibble).to_bytes(4, "little") + len(payload).to_bytes(4, "little") + payload


def hex_chunks(data):
    digits = data.hex()
    parts = [digits[at:at + HEX_CHUNK_DIGITS] for at in range(0, len(digits), HEX_CHUNK_DIGITS)]
    return "&[" + ", ".join('b"%s"' % part for part in parts) + "]"


def main():
    version = subprocess.run([ZSTD, "--version"], stdout=subprocess.PIPE, check=True).stdout.decode().strip()
    samples = records(7, 3000)
    trained = train(samples, 4096)
    assert trained[:4] == bytes.fromhex("37a430ec")
    raw_dictionary = text(99, 1500)
    dictionaries = [trained, raw_dictionary]
    fresh = records(8, 6)

    small = []

    def add(name, data, args, dictionary=0, known_size=True, wrap=None):
        packed = compress(data, args, dictionaries[dictionary - 1] if dictionary else None, known_size)
        if wrap:
            packed = wrap(packed)
        small.append((name, dictionary, packed, data))

    add("empty", b"", ["-3"])
    add("empty_stream", b"", ["-3"], known_size=False)
    add("one_byte", b"\x7e", ["-3"])
    add("run", b"a" * 1000, ["-3"])
    add("text_3", text(1, 3000), ["-3"])
    add("text_19", text(2, 3000), ["-19"])
    add("text_stream", text(3, 2500), ["-5"], known_size=False)
    add("text_no_check", text(4, 2000), ["-3", "--no-check"])
    add("noise", noise(5, 2000), ["-3"])
    add("binary_1", binary(6, 4000), ["-1"])
    add("binary_19", binary(6, 4000), ["-19"])
    add("short_text", text(11, 90), ["-19"])
    for index, record in enumerate(fresh[:3]):
        add("trained_3_%d" % index, record, ["-3"], dictionary=1)
    for index, record in enumerate(fresh[3:]):
        add("trained_19_%d" % index, record, ["-19", "--no-check"], dictionary=1)
    add("trained_long", b"".join(records(12, 12)), ["-3"], dictionary=1)
    add("raw_dictionary_3", raw_dictionary[400:900] + text(13, 300), ["-3"], dictionary=2)
    add("raw_dictionary_19", text(14, 200) + raw_dictionary[100:1400], ["-19"], dictionary=2)
    first = compress(text(15, 700), ["-3"])
    second = compress(text(16, 900), ["-19"])
    small.append(("two_frames", 0, first + second, text(15, 700) + text(16, 900)))
    small.append(("skippable", 0, skippable(b"sidewinder", 3) + first + skippable(b"", 15), text(15, 700)))

    large = []

    def add_large(name, data, args, known_size=True):
        packed = compress(data, args, None, known_size)
        large.append((name, packed, len(data), data[:32], data[-32:]))

    add_large("text_1", text(21, 140000), ["-1"])
    add_large("text_3", text(26, 50000), ["-3"])
    add_large("text_19", text(21, 140000), ["-19"])
    add_large("binary_3", binary(22, 180000), ["-3"])
    add_large("binary_22", binary(22, 180000), ["--ultra", "-22"])
    add_large("patchwork_1", patchwork(23, 200000), ["-1"])
    add_large("patchwork_9", patchwork(24, 300000), ["-9"])
    add_large("run_stream", b"\x00" * 70000, ["-1"], known_size=False)
    add_large("zeros", bytes(3000000), ["-3"])
    add_large("far_matches", noise(25, 9000) + bytes(2000000) + noise(25, 9000), ["-19", "--long=22"])

    lines = []
    lines.append("pub const DICTIONARIES: &[&[u8]] = &[")
    for dictionary in dictionaries:
        lines.append('    b"%s",' % dictionary.hex())
    lines.append("];")
    lines.append("")
    lines.append("pub const CASES: &[(&str, usize, &[u8], &[u8])] = &[")
    for name, dictionary, packed, data in small:
        lines.append('    ("%s", %d, b"%s", b"%s"),' % (name, dictionary, packed.hex(), data.hex()))
    lines.append("];")
    lines.append("")
    lines.append("pub const LARGE: &[(&str, &[&[u8]], usize, &[u8], &[u8])] = &[")
    for name, packed, length, head, tail in large:
        lines.append('    ("%s", %s, %d, b"%s", b"%s"),' % (name, hex_chunks(packed), length, head.hex(), tail.hex()))
    lines.append("];")
    open(OUT, "w").write("\n".join(lines) + "\n")
    sys.stderr.write("%s: %d small, %d large, %d bytes\n" % (version, len(small), len(large), os.path.getsize(OUT)))


if __name__ == "__main__":
    main()
