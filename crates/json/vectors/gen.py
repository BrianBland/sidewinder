import json
import os
import random
import re

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "..", "src", "vectors.rs")

U64_PATTERN = re.compile(r"\A(0|[1-9][0-9]*)\Z")


class Raw:
    def __init__(self, text):
        self.text = text


class Pairs:
    def __init__(self, pairs):
        self.pairs = pairs


class Rejected(Exception):
    pass


def refuse_constant(name):
    raise Rejected(name)


def has_surrogate(text):
    return any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def check_strings(value):
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if has_surrogate(item):
                raise Rejected("surrogate")
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, Pairs):
            for key, member in item.pairs:
                stack.append(key)
                stack.append(member)


def oracle_parse(data):
    try:
        text = data.decode("utf-8", "strict")
        value = json.loads(
            text,
            object_pairs_hook=Pairs,
            parse_float=Raw,
            parse_int=Raw,
            parse_constant=refuse_constant,
        )
        check_strings(value)
    except (ValueError, Rejected, RecursionError):
        return None
    return (value,)


def canonical_text(value):
    if isinstance(value, Pairs):
        members = [json.dumps(key, ensure_ascii=False) + ":" + canonical_text(member) for key, member in value.pairs]
        return "{" + ",".join(members) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical_text(item) for item in value) + "]"
    if isinstance(value, Raw):
        return value.text
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if value is True:
        return "true"
    if value is False:
        return "false"
    assert value is None
    return "null"


def canonical(value):
    return canonical_text(value).encode("utf-8")


def kind_code(value):
    if value is None:
        return 0
    if value is False:
        return 1
    if value is True:
        return 2
    if isinstance(value, Raw):
        return 3
    if isinstance(value, str):
        return 4
    if isinstance(value, list):
        return 5
    assert isinstance(value, Pairs)
    return 6


def length_of(value):
    if isinstance(value, list):
        return len(value)
    if isinstance(value, Pairs):
        return len(value.pairs)
    return 0


def literal(data):
    out = []
    for byte in data:
        if 0x20 <= byte < 0x7F and byte not in (0x22, 0x5C):
            out.append(chr(byte))
        else:
            out.append("\\x%02x" % byte)
    return 'b"' + "".join(out) + '"'


STRING_ALPHABET = (
    list("abcxyzABC0189 _-/:.,{}[]") * 3
    + ['"', "\\", "\b", "\f", "\n", "\r", "\t", "\x00", "\x01", "\x1f", "\x7f"]
    + ["\u00e9", "\u07ff", "\u0800", "\u20ac", "\u2028", "\ud7ff", "\ue000", "\uffff", "\U00010000", "\U0001f600", "\U0010ffff"]
)

SHORT_ESCAPES = {'"': '\\"', "\\": "\\\\", "/": "\\/", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}

NUMBERS = [
    "0", "-0", "1", "-1", "7", "10", "42", "123456789", "4294967295", "4294967296", "9223372036854775807",
    "18446744073709551615", "18446744073709551616", "99999999999999999999", "340282366920938463463374607431768211456",
    "0.0", "-0.0", "0.5", "1.25", "-3.14159", "1e0", "1E0", "1e+2", "1E-2", "0e0", "-0e-0", "1.5e300",
    "2.5E+10", "123.456e-7", "1e999999", "0.000000000000000000000000000001", "100", "1000000",
]


def random_hex_case(rng, text):
    return "".join(char.upper() if rng.randrange(2) else char.lower() for char in text)


def unicode_escape(rng, char):
    code = ord(char)
    if code < 0x10000:
        return "\\u" + random_hex_case(rng, "%04x" % code)
    code -= 0x10000
    high = 0xD800 + (code >> 10)
    low = 0xDC00 + (code & 0x3FF)
    return "\\u" + random_hex_case(rng, "%04x" % high) + "\\u" + random_hex_case(rng, "%04x" % low)


def serialize_string(rng, text, escape_bias):
    out = ['"']
    for char in text:
        must_escape = char in '"\\' or ord(char) < 0x20
        roll = rng.random()
        if must_escape or roll < escape_bias:
            if char in SHORT_ESCAPES and rng.randrange(3) != 0:
                out.append(SHORT_ESCAPES[char])
            else:
                out.append(unicode_escape(rng, char))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def random_string(rng):
    length = rng.choice([0, 0, 1, 1, 2, 3, 5, 8, 13])
    return "".join(rng.choice(STRING_ALPHABET) for _ in range(length))


def gap(rng, density):
    if rng.random() >= density:
        return ""
    return "".join(rng.choice(" \t\n\r") for _ in range(rng.randrange(1, 4)))


def random_document(rng, depth, density, escape_bias):
    roll = rng.random()
    if depth <= 0 or roll < 0.45:
        pick = rng.randrange(6)
        if pick == 0:
            return rng.choice(["null", "true", "false"])
        if pick <= 2:
            return rng.choice(NUMBERS)
        return serialize_string(rng, random_string(rng), escape_bias)
    count = rng.choice([0, 1, 1, 2, 3, 4, 6])
    if roll < 0.72:
        items = [gap(rng, density) + random_document(rng, depth - 1, density, escape_bias) + gap(rng, density) for _ in range(count)]
        return "[" + (",".join(items) if items else gap(rng, density)) + "]"
    members = []
    names = []
    for _ in range(count):
        if names and rng.random() < 0.1:
            name = rng.choice(names)
        else:
            name = random_string(rng)
        names.append(name)
        members.append(
            gap(rng, density)
            + serialize_string(rng, name, escape_bias)
            + gap(rng, density)
            + ":"
            + gap(rng, density)
            + random_document(rng, depth - 1, density, escape_bias)
            + gap(rng, density)
        )
    return "{" + (",".join(members) if members else gap(rng, density)) + "}"


HAND_WRITTEN = [
    b"null", b"true", b"false", b"0", b"-0", b"1", b"\"\"", b"[]", b"{}", b" [ ] ", b"\t{\n}\r", b"[[]]", b"[{}]",
    b"{\"a\":{}}", b"[[],[]]", b"[1,2,3]", b"{\"a\":1,\"b\":2}", b"{\"a\":1,\"a\":2}", b"{\"\":0}",
    b"[null,true,false]", b"\"\\u0000\"", b"\"\\ud83d\\ude00\"", b"\"\\uD83D\\uDE00\"", b"\"\\u00e9\"",
    b"\"\xc3\xa9\"", b"\"\xe2\x82\xac\"", b"\"\xf0\x9f\x98\x80\"", b"\"\xf4\x8f\xbf\xbf\"", b"\"\x7f\"",
    b"\"\\/\"", b"\"/\"", b"\"\\\\\"", b"\"\\\"\"", b"\"\\b\\f\\n\\r\\t\"", b"{\"a\\u0062\":1}", b"{\"k\\\"\":[1]}",
    b"1E5", b"1e-5", b"1.0", b"-1.5e+3", b"123456789012345678901234567890", b"[1 ,2]", b"[1, 2]", b"{\"a\" : 1}",
    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x1b4\",true]}",
    b"{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{\"number\":\"0x10\",\"hash\":\"0x00ff\",\"transactions\":[]}}",
    b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}",
    b"", b" ", b"\n", b"[", b"]", b"{", b"}", b"[]]", b"{}}", b"[[]", b"{\"a\"", b"{\"a\":", b"{\"a\":1", b"{\"a\":1,",
    b"{\"a\":1,}", b"[1,]", b"[,1]", b"[,]", b"[1,,2]", b"{,}", b"{\"a\":1,,\"b\":2}", b"{\"a\" 1}", b"{\"a\"::1}",
    b"{a:1}", b"{1:1}", b"{'a':1}", b"['a']", b"{\"a\":1 \"b\":2}", b"[1 2]", b"[1:2]", b"{\"a\",1}", b"{\"a\":1:2}",
    b"{null:1}", b"{[]:1}", b"{\"a\":}", b"[}", b"{]", b"[1}", b"{\"a\":1]", b"1 2", b"1,", b",1", b"null null",
    b"[] []", b"{}{}", b"[]{}", b"nul", b"nulll", b"Null", b"NULL", b"tru", b"truee", b"True", b"fals", b"falsey",
    b"False", b"n", b"t", b"f", b"nan", b"NaN", b"Infinity", b"-Infinity", b"-NaN", b"inf", b"undefined",
    b"01", b"-01", b"00", b"-00", b"1.", b"1.e1", b".5", b"-.5", b"+1", b"+0", b"-", b"--1", b"1e", b"1e+", b"1e-",
    b"1E", b"1ee1", b"1e1.5", b"1.5.5", b"0x10", b"0X1", b"1a", b"1_000", b"1,000", b"- 1", b"-a", b"1 e1", b"1e 1",
    b"0e", b"0.", b"0.e", b"2.e3", b"-1.", b"[-]", b"[1.]", b"[.1]", b"[0e]", b"[01]", b"[-012]", b"1.0e", b"1.0e+",
    b"\"", b"\"a", b"\"\\\"", b"\"\\", b"\"\\x41\"", b"\"\\a\"", b"\"\\0\"", b"\"\\'\"", b"\"\\u\"", b"\"\\u1\"",
    b"\"\\u12\"", b"\"\\u123\"", b"\"\\u123g\"", b"\"\\uG000\"", b"\"\\u 123\"", b"\"\\u+123\"", b"\"\\u-123\"",
    b"\"\\u0x1\"", b"\"\\U0041\"", b"\"\\ud800\"", b"\"\\udc00\"", b"\"\\ud800\\ud800\"", b"\"\\udc00\\ud800\"",
    b"\"\\ud800a\"", b"\"\\ud800\\n\"", b"\"\\ud800\\u0041\"", b"\"\\ud800\\udbff\"", b"\"\\ud800\\ue000\"",
    b"\"\\udbff\\udfff\"", b"\"\\ud800\\udc00\"", b"\"\\ud7ff\"", b"\"\\ue000\"", b"\"\\ud83d\"", b"\"\\ude00\"",
    b"\"\\ud83d\\ude0\"", b"\"\\ud83d\\u\"", b"\"\\ud83d\\\"", b"\"\\ud83d", b"\"a\\ud83d\\ude00b\"", b"{\"\\ud800\":1}",
    b"\"\x00\"", b"\"\x01\"", b"\"\x1f\"", b"\"\n\"", b"\"\t\"", b"\"\r\"", b"\"a\nb\"", b"\"\x20\"",
    b"\"\x80\"", b"\"\xbf\"", b"\"\xc0\x80\"", b"\"\xc1\xbf\"", b"\"\xc2\"", b"\"\xc2\x7f\"", b"\"\xc2\xc0\"",
    b"\"\xc2\x80\"", b"\"\xdf\xbf\"", b"\"\xe0\x80\x80\"", b"\"\xe0\x9f\xbf\"", b"\"\xe0\xa0\x80\"", b"\"\xe0\xa0\"",
    b"\"\xed\x9f\xbf\"", b"\"\xed\xa0\x80\"", b"\"\xed\xbf\xbf\"", b"\"\xee\x80\x80\"", b"\"\xef\xbf\xbf\"",
    b"\"\xef\xbf\"", b"\"\xe2\x82\"", b"\"\xe2\x28\xa1\"", b"\"\xe2\x82\x28\"", b"\"\xf0\x80\x80\x80\"",
    b"\"\xf0\x8f\xbf\xbf\"", b"\"\xf0\x90\x80\x80\"", b"\"\xf0\x90\x80\"", b"\"\xf0\x90\"", b"\"\xf0\"",
    b"\"\xf0\x9f\x98\x28\"", b"\"\xf0\x9f\x28\x80\"", b"\"\xf0\x28\x98\x80\"", b"\"\xf4\x90\x80\x80\"",
    b"\"\xf4\x8f\xbf\xbf\xbf\"", b"\"\xf5\x80\x80\x80\"", b"\"\xf8\x88\x80\x80\x80\"", b"\"\xfe\"", b"\"\xff\"",
    b"\xef\xbb\xbfnull", b"\xef\xbb\xbf[]", b"\xff", b"\x80", b"\x00", b"null\x00", b"\x00null", b"[\x00]",
    b"\x0bnull", b"\x0cnull", b"null\x0b", b"[1,\x0c2]", b"\xc2\xa0null", b"\xe2\x80\x8bnull", b"[\xc2\xa0]",
    b"n\x00u\x00l\x00l\x00", b"\xff\xfen\x00u\x00l\x00l\x00", b"/**/null", b"null//", b"[1,/*x*/2]", b"#\nnull",
    b"\"a\" \"b\"", b"\"a\"x", b"x\"a\"", b"[\"a\" \"b\"]", b"[\"a\",]", b"{\"a\":\"b\",}", b"{\"a\":\"b\"}x",
    b"[true false]", b"[truefalse]", b"[nulltrue]", b"[1true]", b"[true1]", b"[\"a\"1]", b"[1\"a\"]", b"[-1-1]",
    b"[1e1e1]", b"[[1]", b"[1]]", b"{\"a\":[}", b"{\"a\":{]}", b"[{\"a\":1},]", b"[[[[[[[[[[1]]]]]]]]]]",
    b"{\"a\":[1,{\"b\":2}],\"b\":{\"c\":[],\"d\":4},\"c\":3,\"d\":[[5]],\"e\":\"6\"}",
    b"{\"x\":{\"y\":{\"z\":[0,[1,[2]]]}},\"y\":[{\"x\":1},{\"z\":2}],\"z\\u0021\":{},\"z!\":7,\"z\":null}",
    b"[[1,[2,3]],{\"a\":[4]},[],5,[[[6]]],\"7\"]",
    b"[[[[[[[[[[1]]]]]]]]]", b"{\"a\":{\"a\":{\"a\":{\"a\":{}}}}}", b"{\"a\":{\"a\":{\"a\":{\"a\":{}}}}",
    b"\"\\u00E9\\u00e9\"", b"\"\\uFFFF\"", b"\"\\uffff\"", b"\"\\uDBFF\\uDFFF\"", b"[\"\\\\\\\"\"]", b"\"\\\\u0041\"",
    b"{\"a\":\"\\u0041\",\"\\u0041\":\"a\",\"A\":2}", b"{\"k\\n\":1,\"k\n\":2}", b"\"\\/\\/\"", b"\"a\\tb\"",
]


def mutate(rng, data):
    if not data:
        return data
    interesting = b",:\"\\{}[]0123456789-+.eE tfnul\x00\x1f\x7f\x80\xc3\xa9\xff\n\tx/"
    choice = rng.randrange(6)
    position = rng.randrange(len(data))
    if choice == 0:
        return data[:position] + data[position + 1:]
    if choice == 1:
        return data[:position] + bytes([rng.choice(interesting)]) + data[position:]
    if choice == 2:
        return data[:position] + bytes([rng.choice(interesting)]) + data[position + 1:]
    if choice == 3:
        return data[:position]
    if choice == 4:
        other = rng.randrange(len(data))
        low, high = min(position, other), max(position, other)
        return data[:high] + data[low:high] + data[high:]
    other = rng.randrange(len(data))
    low, high = min(position, other), max(position, other)
    return data[:low] + data[high:]


WORD_BOUNDARY_SPECIALS = [
    b"\x00",
    b"\x1f",
    b"\x20",
    b"\x7f",
    b"\\n",
    b"\\",
    b"\\x",
    b"\x80",
    b"\xc3\xa9",
    b"\xc3",
    b"\xff",
    b'"',
]


def main():
    rng = random.Random(0x4A50)
    valid = {}
    invalid = {}

    def classify(data):
        parsed = oracle_parse(data)
        if parsed is None:
            invalid[data] = True
        else:
            valid[data] = parsed[0]

    for data in HAND_WRITTEN:
        classify(data)

    generated = []
    for round_index in range(170):
        depth = rng.choice([0, 1, 2, 3, 4, 5])
        density = rng.choice([0.0, 0.0, 0.3, 0.8])
        escape_bias = rng.choice([0.0, 0.0, 0.2, 0.7])
        text = gap(rng, density) + random_document(rng, depth, density, escape_bias) + gap(rng, density)
        data = text.encode("utf-8")
        if len(data) > 1500:
            continue
        assert oracle_parse(data) is not None, data
        generated.append(data)
        classify(data)

    for data in generated:
        if len(data) > 160:
            continue
        for _ in range(5):
            classify(mutate(rng, data))
        if len(data) <= 40:
            for cut in range(len(data)):
                classify(data[:cut])

    for data in list(HAND_WRITTEN):
        for _ in range(3):
            classify(mutate(rng, data))

    for special in WORD_BOUNDARY_SPECIALS:
        for lead in range(18):
            classify(b'"' + b"a" * lead + special + b"b" * 9 + b'"')

    lines = []
    lines.append("pub const VALID: &[(&[u8], &[u8], u8, usize)] = &[")
    for data, value in valid.items():
        lines.append("    (%s, %s, %d, %d)," % (literal(data), literal(canonical(value)), kind_code(value), length_of(value)))
    lines.append("];")
    lines.append("")

    lines.append("pub const INVALID: &[&[u8]] = &[")
    for data in invalid:
        lines.append("    %s," % literal(data))
    lines.append("];")
    lines.append("")

    lines.append("pub const LOOKUPS: &[(&[u8], &[u8], &[u8])] = &[")
    lookup_count = 0
    for data, value in valid.items():
        if not isinstance(value, Pairs) or len(data) > 120:
            continue
        keys = []
        for key, _ in value.pairs:
            for candidate in (key, key + "x", key[:-1]):
                if candidate not in keys:
                    keys.append(candidate)
        for candidate in ("", "missing"):
            if candidate not in keys:
                keys.append(candidate)
        for key in keys:
            expected = b""
            for name, member in value.pairs:
                if name == key:
                    expected = canonical(member)
                    break
            lines.append("    (%s, %s, %s)," % (literal(data), literal(key.encode("utf-8")), literal(expected)))
            lookup_count += 1
    lines.append("];")
    lines.append("")
    assert lookup_count > 100

    lines.append("pub const ELEMENTS: &[(&[u8], usize, &[u8])] = &[")
    element_count = 0
    for data, value in valid.items():
        if not isinstance(value, list) or len(data) > 120:
            continue
        for position in list(range(len(value))) + [len(value), len(value) + 5]:
            expected = canonical(value[position]) if position < len(value) else b""
            lines.append("    (%s, %d, %s)," % (literal(data), position, literal(expected)))
            element_count += 1
    lines.append("];")
    lines.append("")
    assert element_count > 100

    number_texts = list(NUMBERS) + [
        "18446744073709551614", "18446744073709551617", "18446744073709551620", "28446744073709551615",
        "184467440737095516150", "1844674407370955161", "10000000000000000000", "9999999999999999999",
        "20000000000000000000", "1e1", "5.0", "-5", "000" , "12345678901234567890",
    ]
    lines.append("pub const NUMBERS: &[(&[u8], bool, u64)] = &[")
    for text in number_texts:
        data = text.encode("ascii")
        if oracle_parse(data) is None:
            continue
        fits = U64_PATTERN.match(text) is not None and int(text) <= 0xFFFFFFFFFFFFFFFF
        lines.append("    (%s, %s, %d)," % (literal(data), "true" if fits else "false", int(text) if fits else 0))
    lines.append("];")
    lines.append("")

    lines.append("pub const WRITTEN: &[(&[u8], &[u8], u64, u64, bool, &[u8])] = &[")
    for _ in range(48):
        payload = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 2, 20, 32, 33])))
        note = random_string(rng)
        quantity = rng.choice([0, 1, 15, 16, 255, 0xFFFFFFFFFFFFFFFF, rng.randrange(1 << rng.randrange(1, 65))])
        number = rng.choice([0, 9, 10, 99, 100, 0xFFFFFFFFFFFFFFFF, 10 ** rng.randrange(20), rng.randrange(1 << rng.randrange(1, 65))])
        number = min(number, 0xFFFFFFFFFFFFFFFF)
        flag = rng.randrange(2) == 1
        document = {
            "data": "0x" + payload.hex(),
            "n" + note: note,
            "quantities": [hex(quantity), hex(number)],
            "id": number,
            "flag": flag,
            "nothing": None,
            "empty": {},
            "list": [[], {}, flag, None, number],
        }
        expected = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        lines.append(
            "    (%s, %s, %d, %d, %s, %s),"
            % (literal(payload), literal(note.encode("utf-8")), quantity, number, "true" if flag else "false", literal(expected))
        )
    lines.append("];")

    with open(OUTPUT, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    print("valid", len(valid), "invalid", len(invalid), "lookups", lookup_count, "elements", element_count)


main()
