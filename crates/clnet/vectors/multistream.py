import os

HEADER = b"/multistream/1.0.0"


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


def message(line):
    return varint(len(line) + 1) + line + b"\n"


def negotiate(dialer, listener):
    to_listener = message(HEADER)
    to_dialer = message(HEADER)
    for index, name in enumerate(dialer):
        to_listener += message(name)
        if name in listener:
            to_dialer += message(name)
            return to_listener, to_dialer, index, listener.index(name)
        to_dialer += message(b"na")
    return to_listener, to_dialer, -1, -1


def rust_bytes(data):
    return "&[" + ", ".join(str(b) for b in data) + "]"


def rust_list(names):
    return "&[" + ", ".join(rust_bytes(n) for n in names) + "]"


def main():
    long_name = b"/" + b"x" * 300
    cases = [
        ([b"/noise"], [b"/noise"]),
        ([b"/yamux/1.0.0"], [b"/mplex/6.7.0", b"/yamux/1.0.0"]),
        ([b"/mplex/6.7.0", b"/yamux/1.0.0"], [b"/yamux/1.0.0"]),
        ([b"/meshsub/1.2.0", b"/meshsub/1.1.0", b"/meshsub/1.0.0"], [b"/meshsub/1.1.0", b"/meshsub/1.0.0", b"/floodsub/1.0.0"]),
        ([b"/ipfs/id/1.0.0"], [b"/ipfs/ping/1.0.0"]),
        ([b"/a", b"/b", b"/c"], [b"/d"]),
        ([b"/a", b"/b", b"/c"], [b"/c", b"/b", b"/a"]),
        ([long_name], [long_name]),
        ([b"/ipfs/ping/1.0.0"], [b"/ipfs/ping/1.0.0", b"/ipfs/id/1.0.0", b"/ipfs/id/push/1.0.0"]),
        ([b"/na"], [b"/na"]),
    ]
    lines = ["pub const NEGOTIATIONS: &[(&[&[u8]], &[&[u8]], &[u8], &[u8], i32, i32)] = &["]
    for dialer, listener in cases:
        to_listener, to_dialer, dialer_index, listener_index = negotiate(dialer, listener)
        lines.append(f"    ({rust_list(dialer)}, {rust_list(listener)}, {rust_bytes(to_listener)}, {rust_bytes(to_dialer)}, {dialer_index}, {listener_index}),")
    lines.append("];")
    lines.append("")
    lines.append(f"pub const OVERSIZED_MESSAGE: &[u8] = {rust_bytes(varint(1025) + b'/' + b'y' * 1023 + bytes([10]))};")
    lines.append(f"pub const LARGEST_MESSAGE: &[u8] = {rust_bytes(message(b'/' + b'y' * 1022))};")
    lines.append(f"pub const HEADER_MESSAGE: &[u8] = {rust_bytes(message(HEADER))};")
    lines.append(f"pub const WRONG_HEADER_MESSAGE: &[u8] = {rust_bytes(message(b'/multistream/2.0.0'))};")
    lines.append(f"pub const MISSING_NEWLINE_MESSAGE: &[u8] = {rust_bytes(varint(len(HEADER)) + HEADER)};")
    lines.append(f"pub const EMPTY_MESSAGE: &[u8] = {rust_bytes(varint(0))};")
    lines.append(f"pub const UNKNOWN_PROPOSAL_MESSAGE: &[u8] = {rust_bytes(message(b'/unknown'))};")
    lines.append(f"pub const NOT_AVAILABLE_MESSAGE: &[u8] = {rust_bytes(message(b'na'))};")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "multistream_vectors.rs")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
