import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "dictionaries.rs")
SOURCE = os.path.expanduser(os.environ.get(
    "RETH_ZSTD_COMPRESSORS", "~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/reth-zstd-compressors-0.8.2"))


def emit(lines, name, path):
    data = open(path, "rb").read()
    assert data[:4] == bytes.fromhex("37a430ec")
    padded = data + bytes(-len(data) % 8)
    words = [int.from_bytes(padded[at:at + 8], "little") for at in range(0, len(padded), 8)]
    lines.append("pub const %s_LENGTH: usize = %d;" % (name, len(data)))
    lines.append("pub static %s: [u64; %d] = [" % (name, len(words)))
    for at in range(0, len(words), 6):
        lines.append("    " + " ".join("0x%016x," % word for word in words[at:at + 6]))
    lines.append("];")


def main():
    lines = []
    emit(lines, "TRANSACTION_DICTIONARY", os.path.join(SOURCE, "transaction_dictionary.bin"))
    lines.append("")
    emit(lines, "RECEIPT_DICTIONARY", os.path.join(SOURCE, "receipt_dictionary.bin"))
    open(OUT, "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
