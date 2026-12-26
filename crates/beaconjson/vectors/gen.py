import json
import os
import random
import sys
import time
import urllib.error
import urllib.request

PIECE = 30000


def get(base, path, accept, pause):
    time.sleep(pause)
    request = urllib.request.Request(base.rstrip("/") + path, headers={"Accept": accept, "User-Agent": "rpc-client"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def smallest(base, route, newest, count, pause):
    best = None
    for slot in range(newest, newest - count, -1):
        body = get(base, route % slot, "application/octet-stream", pause)
        if body is not None and (best is None or len(body) < len(best[1])):
            best = (slot, body)
    return best


def text_of(base, route, slot, pause):
    raw = get(base, route % slot, "application/json", pause)
    answer = json.loads(raw)
    text = json.dumps(answer["data"], separators=(",", ":")).encode()
    if text not in raw:
        sys.exit("gen.py: the server does not write JSON the way this script does")
    return answer.get("version", ""), text


def pieces(data, quote):
    out = []
    for at in range(0, max(len(data), 1), PIECE):
        part = data[at:at + PIECE]
        out.append('b"%s"' % (quote(part)))
    return "&[" + ", ".join(out) + "]"


def as_hex(part):
    return part.hex()


def as_text(part):
    return part.decode().replace("\\", "\\\\").replace('"', '\\"')


def head_slot(base, pause):
    return int(json.loads(get(base, "/eth/v1/beacon/headers/head", "application/json", pause))["data"]["header"]["message"]["slot"])


def main():
    mainnet, sepolia = os.environ.get("SW_L1_BEACON"), os.environ.get("SW_SEPOLIA_BEACON")
    if not mainnet or not sepolia:
        sys.exit("gen.py: set SW_L1_BEACON to a mainnet beacon node (Fulu) and SW_SEPOLIA_BEACON to one of Sepolia (Gloas)")
    given = [int(word) for word in sys.argv[1:4]]
    block, envelope = "/eth/v2/beacon/blocks/%d", "/eth/v1/beacon/execution_payload_envelopes/%d"
    wanted = [
        ("SignedBeaconBlock", mainnet, block, 0.3, 32),
        ("SignedBeaconBlock", sepolia, block, 1.0, 4),
        ("SignedExecutionPayloadEnvelope", sepolia, envelope, 1.0, 12),
    ]
    cases = []
    for index, (form, base, route, pause, count) in enumerate(wanted):
        if index < len(given):
            slot, body = given[index], get(base, route % given[index], "application/octet-stream", pause)
        else:
            slot, body = smallest(base, route, head_slot(base, pause) - 2, count, pause)
        version, text = text_of(base, route, slot, pause)
        cases.append((form, version, slot, body, text))
    out = ["pub struct Case {", "    pub form: &'static str,", "    pub fork: &'static str,", "    pub slot: u64,",
           "    pub ssz: &'static [&'static [u8]],", "    pub json: &'static [&'static [u8]],", "}", "",
           "pub const CASES: &[Case] = &["]
    for form, version, slot, body, text in cases:
        out.append('    Case { form: "%s", fork: "%s", slot: %d, ssz: %s, json: %s },' % (form, version, slot, pieces(body, as_hex), pieces(text, as_text)))
    out += ["];", ""]
    chance = random.Random(20261226)
    numbers = [0, 1, 9, 10, 99, 100, 10**19 - 1, 10**19, 2**64 - 1, 2**64, 10**38 - 1, 10**38, 2**128 - 1, 2**128, 10**57, 2**192, 2**256 - 1]
    numbers += [chance.getrandbits(chance.randrange(1, 257)) for _ in range(40)]
    out.append("pub const WIDE: &[(&[u8], &[u8])] = &[")
    for number in numbers:
        out.append('    (b"%s", b"%d"),' % (number.to_bytes(32, "little").hex(), number))
    out += ["];", ""]
    sys.stdout.write("\n".join(out))


main()
