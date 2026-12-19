import os
import struct

DATA, WINDOW_UPDATE, PING, GO_AWAY = 0, 1, 2, 3
SYN, ACK, FIN, RST = 1, 2, 4, 8
WINDOW = 256 * 1024
LARGE = 1024 * 1024


def frame(kind, flags, stream, length, body=b""):
    return struct.pack(">BBHII", 0, kind, flags, stream, length) + body


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def main():
    hello = b"hello yamux"
    block = bytes((i * 7 + 3) % 251 for i in range(40000))
    split = b"".join(frame(DATA, 0, 1, len(block[i:i + 16384]), block[i:i + 16384]) for i in range(0, len(block), 16384))
    names = [
        ("OPEN_1", frame(WINDOW_UPDATE, SYN, 1, 0)),
        ("OPEN_3", frame(WINDOW_UPDATE, SYN, 3, 0)),
        ("OPEN_2", frame(WINDOW_UPDATE, SYN, 2, 0)),
        ("OPEN_1_LARGE", frame(WINDOW_UPDATE, SYN, 1, LARGE - WINDOW)),
        ("ACK_1", frame(WINDOW_UPDATE, ACK, 1, 0)),
        ("ACK_2", frame(WINDOW_UPDATE, ACK, 2, 0)),
        ("ACK_1_LARGE", frame(WINDOW_UPDATE, ACK, 1, LARGE - WINDOW)),
        ("HELLO_BODY", hello),
        ("DATA_1_HELLO", frame(DATA, 0, 1, len(hello), hello)),
        ("DATA_1_HELLO_SYN", frame(DATA, SYN, 1, len(hello), hello)),
        ("DATA_1_HELLO_FIN", frame(DATA, FIN, 1, len(hello), hello)),
        ("DATA_9_HELLO", frame(DATA, 0, 9, len(hello), hello)),
        ("DATA_0_HELLO", frame(DATA, 0, 0, len(hello), hello)),
        ("BLOCK_BODY", block),
        ("DATA_1_BLOCK_SPLIT", split),
        ("FIN_1", frame(DATA, FIN, 1, 0)),
        ("FIN_1_WINDOW_UPDATE", frame(WINDOW_UPDATE, FIN, 1, 0)),
        ("RST_1", frame(WINDOW_UPDATE, RST, 1, 0)),
        ("RST_3", frame(WINDOW_UPDATE, RST, 3, 0)),
        ("WINDOW_1_HALF", frame(WINDOW_UPDATE, 0, 1, WINDOW // 2)),
        ("WINDOW_1_MAX", frame(WINDOW_UPDATE, 0, 1, 0xFFFFFFFF)),
        ("DATA_1_HALF_WINDOW_HEADER", frame(DATA, 0, 1, WINDOW // 2)),
        ("DATA_1_OVER_WINDOW_HEADER", frame(DATA, 0, 1, WINDOW + 1)),
        ("DATA_1_FULL_WINDOW_HEADER", frame(DATA, 0, 1, WINDOW)),
        ("DATA_1_ONE_BYTE", frame(DATA, 0, 1, 1, b"x")),
        ("PING_REQUEST", frame(PING, SYN, 0, 0xDEADBEEF)),
        ("PING_RESPONSE", frame(PING, ACK, 0, 0xDEADBEEF)),
        ("GO_AWAY_NORMAL_FRAME", frame(GO_AWAY, 0, 0, 0)),
        ("GO_AWAY_PROTOCOL_ERROR_FRAME", frame(GO_AWAY, 0, 0, 1)),
        ("BAD_VERSION", struct.pack(">BBHII", 1, 0, 0, 1, 0)),
        ("BAD_TYPE", struct.pack(">BBHII", 0, 4, 0, 1, 0)),
    ]
    lines = []
    for name, data in names:
        lines.append(f"pub const {name}: &[u8] = {rust_bytes(data)};")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
