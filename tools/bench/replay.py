import argparse
import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.request


def token(secret):
    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    head = b64(b'{"alg":"HS256","typ":"JWT"}')
    body = b64(json.dumps({"iat": int(time.time())}).encode())
    signed = head + b"." + body
    return (signed + b"." + b64(hmac.new(secret, signed, hashlib.sha256).digest())).decode()


def post(url, body, secret):
    request = urllib.request.Request(url, data=body.encode(), method="POST")
    request.add_header("Content-Type", "application/json")
    if secret is not None:
        request.add_header("Authorization", "Bearer " + token(secret))
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return response.read().decode()
    except urllib.error.HTTPError as error:
        return error.read().decode()


def strip(value):
    if isinstance(value, list):
        return [strip(item) for item in value]
    if isinstance(value, dict):
        return {key: item for key, item in value.items() if key not in ("id", "jsonrpc")}
    return value


def first_difference(left, right, path):
    if type(left) is not type(right):
        return path, left, right
    if isinstance(left, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left or key not in right:
                return path + "." + key, left.get(key, "<absent>"), right.get(key, "<absent>")
            found = first_difference(left[key], right[key], path + "." + key)
            if found:
                return found
        return None
    if isinstance(left, list):
        if len(left) != len(right):
            return path + ".len", len(left), len(right)
        for index in range(len(left)):
            found = first_difference(left[index], right[index], path + "[%d]" % index)
            if found:
                return found
        return None
    return None if left == right else (path, left, right)


def methods(body):
    parsed = json.loads(body)
    items = parsed if isinstance(parsed, list) else [parsed]
    return sorted(set(item["method"] for item in items))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--http", required=True)
    parser.add_argument("--jwt", required=True)
    parser.add_argument("--skip", default="")
    arguments = parser.parse_args()
    secret = bytes.fromhex(open(arguments.jwt).read().strip().removeprefix("0x"))
    skip = set(name for name in arguments.skip.split(",") if name)
    calls = []
    for name, url, auth in (("auth.jsonl", arguments.engine, secret), ("http.jsonl", arguments.http, None)):
        for line in open(arguments.capture + "/" + name):
            record = json.loads(line)
            calls.append((record["t"], record["req"], record["resp"], url, auth))
    calls.sort(key=lambda call: call[0])
    deadline = time.time() + 60
    while True:
        try:
            post(arguments.http, '{"jsonrpc":"2.0","id":0,"method":"eth_chainId","params":[]}', None)
            break
        except urllib.error.URLError:
            if time.time() > deadline:
                raise
            time.sleep(0.1)
    matched = 0
    differing = 0
    for _, request, expected, url, auth in calls:
        names = methods(request)
        if skip.intersection(names):
            continue
        started = time.perf_counter()
        actual = post(url, request, auth)
        elapsed = (time.perf_counter() - started) * 1000
        found = first_difference(strip(json.loads(expected)), strip(json.loads(actual)), "$")
        if found:
            differing += 1
            print("DIFF %s %.1fms %s expected=%s actual=%s" % (",".join(names), elapsed, found[0], json.dumps(found[1])[:200], json.dumps(found[2])[:200]))
        else:
            matched += 1
            print("ok   %s %.1fms" % (",".join(names), elapsed))
    print("replay: %d matched, %d differing" % (matched, differing))
    sys.exit(1 if differing else 0)


if __name__ == "__main__":
    main()
