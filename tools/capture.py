import argparse
import concurrent.futures
import json
import os
import sys
import urllib.request


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method} {params}: {out['error']}")
    return out["result"]


def block(url, n, prestate):
    b = call(url, "eth_getBlockByNumber", [hex(n), True])
    raw = [call(url, "eth_getRawTransactionByHash", [t["hash"]]) for t in b["transactions"]]
    receipts = call(url, "eth_getBlockReceipts", [hex(n)])
    rec = {"number": n, "block": b, "raw_transactions": raw, "receipts": receipts}
    if prestate:
        rec["prestate"] = call(url, "debug_traceBlockByNumber", [hex(n), {"tracer": "prestateTracer"}])
    return rec


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", default=os.environ.get("SW_BASE_RPC"), required="SW_BASE_RPC" not in os.environ)
    p.add_argument("--start", type=int, required=True)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--prestate", action="store_true")
    p.add_argument("--jobs", type=int, default=16)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        recs = ex.map(lambda n: block(a.rpc, n, a.prestate), range(a.start, a.start + a.count))
        with open(a.out, "w") as f:
            for r in recs:
                f.write(json.dumps(r, separators=(",", ":")))
                f.write("\n")
    print(f"wrote {a.count} blocks to {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
