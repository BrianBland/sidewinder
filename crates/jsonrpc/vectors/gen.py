import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")
BASE_REPO = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
BASE_CLIENT_SOURCE = os.path.join(BASE_REPO, "crates/common/network/src/engine.rs")
BASE_SERVER_SOURCE = os.path.join(BASE_REPO, "crates/execution/rpc/src/engine.rs")
MESSAGES = {-32700: "Parse error", -32600: "Invalid Request", -32601: "Method not found", -32602: "Invalid params", -32603: "Internal error"}

IDS = [None, "1", "0", "-7", "1.5", "1e3", "18446744073709551616", '"abc"', '""', '"\\u0041\\"q"', "null", "true", "[1]", "{}"]
VERSIONS = ['"2.0"', '"\\u0032.0"', '"1.0"', "2.0", None]
METHODS = ['"eth_chainId"', '"eth_\\u0063hainId"', '"engine_newPayloadV4"', '""', "7", None, "null"]
PARAMS = [None, "[]", '[1,"a"]', '{"a":1}', "null", '"str"', "5"]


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


def build(identifier, version, method, params, spaced):
    fields = []
    if version is not None:
        fields.append(('"jsonrpc"', version))
    if method is not None:
        fields.append(('"method"', method))
    if params is not None:
        fields.append(('"params"', params))
    if identifier is not None:
        fields.append(('"id"', identifier))
    if spaced:
        return "{ " + " ,\n".join(key + " : " + value for key, value in fields) + " }"
    return "{" + ",".join(key + ":" + value for key, value in fields) + "}"


def judge(text, identifier):
    value = json.loads(text)
    if not isinstance(value, dict):
        return False, "null", b"", 0
    id_valid = True
    if "id" in value:
        held = value["id"]
        id_valid = held is None or isinstance(held, str) or (isinstance(held, (int, float)) and not isinstance(held, bool))
    echo = identifier if (identifier is not None and id_valid) else "null"
    if not id_valid:
        return False, "null", b"", 0
    if value.get("jsonrpc") != "2.0" or not isinstance(value.get("jsonrpc"), str):
        return False, echo, b"", 0
    if not isinstance(value.get("method"), str):
        return False, echo, b"", 0
    params = value.get("params")
    if params is None:
        kind = 0
    elif isinstance(params, list):
        kind = 1
    elif isinstance(params, dict):
        kind = 2
    else:
        return False, echo, b"", 0
    return True, echo, value["method"].encode(), kind


def pick(label, options, counter):
    digest = hashlib.sha256(b"sidewinder/jsonrpc/vectors/" + label + counter.to_bytes(4, "big")).digest()
    return options[int.from_bytes(digest[:4], "big") % len(options)]


def engine_names(path, pattern):
    return sorted(set(re.findall(pattern, open(path).read())))


def main():
    combos = []
    for identifier in IDS:
        combos.append((identifier, VERSIONS[0], METHODS[0], PARAMS[1]))
    for version in VERSIONS:
        combos.append((IDS[1], version, METHODS[0], PARAMS[1]))
    for method in METHODS:
        combos.append((IDS[1], VERSIONS[0], method, PARAMS[1]))
    for params in PARAMS:
        combos.append((IDS[1], VERSIONS[0], METHODS[0], params))
    for counter in range(160):
        combos.append((pick(b"id", IDS, counter), pick(b"version", VERSIONS, counter), pick(b"method", METHODS, counter), pick(b"params", PARAMS, counter)))
    rows = []
    for index, (identifier, version, method, params) in enumerate(combos):
        text = build(identifier, version, method, params, index % 3 == 2)
        valid, echo, name, kind = judge(text, identifier)
        notification = identifier is None
        rows.append((text, valid, notification, echo, name, kind))
    for text in ["[]", "1", '"x"', "null", "true", "[1,2]"]:
        valid, echo, name, kind = judge(text, None)
        rows.append((text, valid, False, echo, name, kind))
    faults = []
    for identifier in ["1", '"abc"', "null", "-7", '"\\u0041\\"q"', "1e3"]:
        for code in sorted(MESSAGES):
            expected = '{"jsonrpc":"2.0","id":' + identifier + ',"error":{"code":' + str(code) + ',"message":' + json.dumps(MESSAGES[code]) + "}}"
            parsed = json.loads(expected)
            assert parsed["error"] == {"code": code, "message": MESSAGES[code]} and parsed["id"] == json.loads(identifier)
            faults.append((identifier, code, expected))
    custom = []
    for code, message in [(-38001, "Unknown payload"), (-32000, 'quote " backslash \\ newline \n tab \t bell \x07 unicode \u00e9'), (0, ""), (2147483647, "max"), (-2147483648, "min"), (-38005, "Unsupported fork")]:
        expected = '{"jsonrpc":"2.0","id":7,"error":{"code":' + str(code) + ',"message":' + json.dumps(message, ensure_ascii=False) + "}}"
        assert json.loads(expected)["error"]["message"] == message
        custom.append((code, message, expected))
    responses = []
    for identifier in [1, "abc", None, 99]:
        responses.append((json.dumps({"jsonrpc": "2.0", "id": identifier, "result": {"a": [1, 2]}}, separators=(",", ":")), json.dumps(identifier), True, 0, b"", '{"a":[1,2]}'))
        responses.append((json.dumps({"jsonrpc": "2.0", "id": identifier, "result": None}), json.dumps(identifier), True, 0, b"", "null"))
        for code, message in [(-32601, "Method not found"), (-38003, "Invalid payload attributes"), (5, 'a"b')]:
            responses.append((json.dumps({"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": identifier}), json.dumps(identifier), False, code, message.encode(), ""))
    client = engine_names(BASE_CLIENT_SOURCE, r'request\(\s*"((?:engine|eth|web3)_[A-Za-z0-9]+)"')
    capabilities = engine_names(BASE_SERVER_SOURCE, r'^\s+"(engine_[A-Za-z0-9]+)",$')
    capabilities_block = re.search(r"ENGINE_CAPABILITIES: &\[&str\] = &\[(.*?)\];", open(BASE_SERVER_SOURCE).read(), re.S).group(1)
    capabilities = re.findall(r'"(engine_[A-Za-z0-9]+)"', capabilities_block)
    assert client and capabilities
    lines = []
    lines.append("pub const CALLS: &[(&[u8], bool, bool, &[u8], &[u8], u8)] = &[")
    for text, valid, notification, echo, name, kind in rows:
        lines.append("    (%s, %s, %s, %s, %s, %d)," % (rust_bytes(text.encode()), str(valid).lower(), str(notification).lower(), rust_bytes(echo.encode()), rust_bytes(name), kind))
    lines.append("];")
    lines.append("")
    lines.append("pub const FAULTS: &[(&[u8], i32, &[u8])] = &[")
    for identifier, code, expected in faults:
        lines.append("    (%s, %d, %s)," % (rust_bytes(identifier.encode()), code, rust_bytes(expected.encode())))
    lines.append("];")
    lines.append("")
    lines.append("pub const CUSTOM_ERRORS: &[(i32, &[u8], &[u8])] = &[")
    for code, message, expected in custom:
        lines.append("    (%d, %s, %s)," % (code, rust_bytes(message.encode()), rust_bytes(expected.encode())))
    lines.append("];")
    lines.append("")
    lines.append("pub const RESPONSES: &[(&[u8], &[u8], bool, i64, &[u8], &[u8])] = &[")
    for text, identifier, is_result, code, message, result in responses:
        lines.append("    (%s, %s, %s, %d, %s, %s)," % (rust_bytes(text.encode()), rust_bytes(identifier.encode()), str(is_result).lower(), code, rust_bytes(message), rust_bytes(result.encode())))
    lines.append("];")
    lines.append("")
    lines.append("pub const BASE_CLIENT_ENGINE_METHODS: &[&[u8]] = &[")
    for name in client:
        lines.append("    %s," % rust_bytes(name.encode()))
    lines.append("];")
    lines.append("")
    lines.append("pub const BASE_ENGINE_CAPABILITIES: &[&[u8]] = &[")
    for name in capabilities:
        lines.append("    %s," % rust_bytes(name.encode()))
    lines.append("];")
    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
