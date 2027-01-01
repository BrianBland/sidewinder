import hashlib
import http.client
import http.server
import io
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "tests", "vectors.rs")
HOST = "node.example:8551"
JSON_TYPE = "application/json"
EXACT_STATUSES = [200, 400, 401, 403, 404, 405, 415, 431, 500, 501, 503, 505]


def stream(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"sidewinder/http/vectors/" + label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


class CaptureSocket:
    def __init__(self, incoming=b""):
        self.sent = b""
        self.incoming = incoming

    def sendall(self, data):
        self.sent += bytes(data)

    def makefile(self, mode, *arguments):
        if "r" in mode:
            return io.BytesIO(self.incoming)
        return KeepOpen(self)

    def close(self):
        pass

    def settimeout(self, value):
        pass

    def setsockopt(self, *arguments):
        pass


class KeepOpen(io.BytesIO):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner

    def write(self, data):
        self.owner.sent += bytes(data)
        return len(data)

    def close(self):
        pass


def client_request(method, target, headers, body, version=11, with_length=True):
    connection = http.client.HTTPConnection("unused.invalid")
    if version == 10:
        connection._http_vsn = 10
        connection._http_vsn_str = "HTTP/1.0"
    connection.sock = CaptureSocket()
    connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
    connection.putheader("Host", HOST)
    for name, value in headers:
        connection.putheader(name, value)
    if with_length:
        connection.putheader("Content-Length", str(len(body)))
    connection.endheaders(body if body else None)
    return connection.sock.sent


class Recorder(http.server.BaseHTTPRequestHandler):
    wbufsize = 1
    protocol_version = "HTTP/1.1"
    seen = None
    reply = None

    def record(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        fields = [(name, value.strip(" \t")) for name, value in self.headers.items()]
        Recorder.seen = (self.command, self.path, fields, body, not self.close_connection)
        status, content_type, payload, keep_alive = Recorder.reply
        self.send_response_only(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        if not keep_alive:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    do_GET = record
    do_POST = record
    do_OPTIONS = record
    do_PUT = record
    do_DELETE = record
    do_HEAD = record
    do_PATCH = record

    def log_message(self, *arguments):
        pass


def serve(wire, reply):
    Recorder.seen = None
    Recorder.reply = reply
    sock = CaptureSocket(wire)
    Recorder(sock, ("127.0.0.1", 1), None)
    return Recorder.seen, sock.sent


def client_view(wire):
    response = http.client.HTTPResponse(CaptureSocket(wire))
    response.begin()
    body = response.read()
    return response.status, response.reason, response.getheaders(), body, not response.will_close


def joined(headers):
    out = b""
    for name, value in headers:
        out += name.encode("latin-1") + b"\x00" + value.encode("latin-1") + b"\x00"
    return out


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


def rust_bool(value):
    return "true" if value else "false"


def main():
    binary = stream(b"binary", 300) + b"\r\n\r\nGET / HTTP/1.1\r\n\r\n" + stream(b"tail", 40)
    rpc = b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
    requests = [
        ("POST", "/", [("Content-Type", JSON_TYPE)], rpc, 11),
        ("POST", "/", [("Content-Type", JSON_TYPE), ("Authorization", "Bearer aaa.bbb.ccc")], rpc, 11),
        ("POST", "/engine?x=1&y=%20z", [("content-type", JSON_TYPE), ("Connection", "close")], rpc, 11),
        ("POST", "/", [("Connection", "keep-alive, Upgrade"), ("X-Empty", "")], b"", 11),
        ("POST", "/", [("CONNECTION", "Keep-Alive")], rpc, 10),
        ("POST", "/", [("Accept", "*/*")], rpc, 10),
        ("GET", "/health", [("Accept", "*/*"), ("User-Agent", "sidewinder-test/1")], b"", 11),
        ("OPTIONS", "*", [("Origin", "http://localhost:3000")], b"", 11),
        ("PUT", "/blob", [("Content-Type", "application/octet-stream")], binary, 11),
        ("DELETE", "/x", [("Connection", "Close"), ("X-Trail", "v \t")], b"", 11),
        ("PATCH", "/y", [("X-Spaces", "a  b\tc")], b"12345", 11),
        ("POST", "/", [("Content-Type", JSON_TYPE)], stream(b"large", 3000), 11),
    ]
    request_rows = []
    exact_request_rows = []
    for method, target, headers, body, version in requests:
        wire = client_request(method, target, headers, body, version)
        seen, _ = serve(wire, (200, JSON_TYPE, b"{}", True))
        assert seen is not None and seen[3] == body
        request_rows.append((wire, seen))
        if version == 11:
            exact_request_rows.append((method, target, headers, body, wire))
    responses = []
    probe = client_request("POST", "/", [], b"")
    bodies = [b"", b'{"jsonrpc":"2.0","id":1,"result":"0x2105"}', binary]
    for status in EXACT_STATUSES:
        for index, body in enumerate(bodies):
            for keep_alive in (True, False):
                content_type = JSON_TYPE if index != 2 else ""
                _, wire = serve(probe, (status, content_type, body, keep_alive))
                view = client_view(wire)
                assert view[3] == body and view[0] == status
                responses.append((wire, status, content_type, body, keep_alive, view))
    lines = []
    lines.append("pub const HOST: &[u8] = " + rust_bytes(HOST.encode()) + ";")
    lines.append("")
    lines.append("pub const REQUESTS: &[(&[u8], &[u8], &[u8], &[u8], &[u8], bool)] = &[")
    for wire, (method, target, headers, body, keep_alive) in request_rows:
        lines.append("    (")
        lines.append("        " + rust_bytes(wire) + ",")
        lines.append("        " + rust_bytes(method.encode()) + ",")
        lines.append("        " + rust_bytes(target.encode()) + ",")
        lines.append("        " + rust_bytes(joined(headers)) + ",")
        lines.append("        " + rust_bytes(body) + ",")
        lines.append("        " + rust_bool(keep_alive) + ",")
        lines.append("    ),")
    lines.append("];")
    lines.append("")
    lines.append("pub const CLIENT_REQUESTS: &[(&[u8], &[u8], &[u8], &[u8], &[u8])] = &[")
    for method, target, headers, body, wire in exact_request_rows:
        lines.append("    (")
        lines.append("        " + rust_bytes(method.encode()) + ",")
        lines.append("        " + rust_bytes(target.encode()) + ",")
        lines.append("        " + rust_bytes(joined(headers)) + ",")
        lines.append("        " + rust_bytes(body) + ",")
        lines.append("        " + rust_bytes(wire) + ",")
        lines.append("    ),")
    lines.append("];")
    lines.append("")
    lines.append("pub const RESPONSES: &[(&[u8], u16, &[u8], &[u8], bool, &[u8], &[u8], bool)] = &[")
    for wire, status, content_type, body, keep_alive, view in responses:
        lines.append("    (")
        lines.append("        " + rust_bytes(wire) + ",")
        lines.append("        %d," % status)
        lines.append("        " + rust_bytes(content_type.encode()) + ",")
        lines.append("        " + rust_bytes(body) + ",")
        lines.append("        " + rust_bool(keep_alive) + ",")
        lines.append("        " + rust_bytes(view[1].encode()) + ",")
        lines.append("        " + rust_bytes(joined(view[2])) + ",")
        lines.append("        " + rust_bool(view[4]) + ",")
        lines.append("    ),")
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
