import argparse
import json
import sys
import time
import urllib.error
import urllib.request

JSON = "application/json"
SSZ = "application/octet-stream"


class Side:
    def __init__(self, url, rate):
        self.url = url.rstrip("/")
        self.gap = 1.0 / rate if rate else 0.0
        self.last = 0.0
        self.count = 0

    def ask(self, path, accept=JSON, body=None, timeout=60):
        wait = self.last + self.gap - time.time()
        if wait > 0:
            time.sleep(wait)
        self.last = time.time()
        self.count += 1
        headers = {"User-Agent": "rpc-client", "Accept": accept}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = JSON
        request = urllib.request.Request(self.url + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                return reply.status, {k.lower(): v for k, v in reply.headers.items()}, reply.read()
        except urllib.error.HTTPError as fault:
            return fault.code, {k.lower(): v for k, v in fault.headers.items()}, fault.read()
        except (OSError, ValueError) as fault:
            return 0, {}, str(fault).encode()


def parsed(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return None


def data_of(side, path):
    status, _, raw = side.ask(path)
    value = parsed(raw)
    return value.get("data") if status == 200 and isinstance(value, dict) else None


def differences(ours, theirs, path, out, most):
    if len(out) >= most:
        return
    if isinstance(ours, dict) and isinstance(theirs, dict):
        for key in list(ours) + [key for key in theirs if key not in ours]:
            if key not in ours or key not in theirs:
                out.append("%s/%s only in %s" % (path, key, "ours" if key in ours else "theirs"))
            else:
                differences(ours[key], theirs[key], path + "/" + key, out, most)
    elif isinstance(ours, list) and isinstance(theirs, list):
        if len(ours) != len(theirs):
            out.append("%s has %d items, theirs %d" % (path, len(ours), len(theirs)))
            return
        for at, (left, right) in enumerate(zip(ours, theirs)):
            differences(left, right, "%s/%d" % (path, at), out, most)
    elif ours != theirs or type(ours) is not type(theirs):
        out.append("%s: %s, theirs %s" % (path, json.dumps(ours)[:90], json.dumps(theirs)[:90]))


def shape(value):
    if isinstance(value, dict):
        return {key: shape(held) for key, held in value.items()}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return type(value).__name__


def same_shape(ours, theirs, path, out):
    if ours in ([], "NoneType") or theirs in ([], "NoneType"):
        return
    if isinstance(ours, dict) and isinstance(theirs, dict):
        for key in set(ours) | set(theirs):
            if key not in ours or key not in theirs:
                out.append("%s/%s only in %s" % (path, key, "ours" if key in ours else "theirs"))
            else:
                same_shape(ours[key], theirs[key], path + "/" + key, out)
    elif isinstance(ours, list) and isinstance(theirs, list):
        same_shape(ours[0], theirs[0], path + "/0", out)
    elif ours != theirs:
        out.append("%s: %s, theirs %s" % (path, ours, theirs))


EXPLAINED = {
    "optimistic": "ours follows without an execution client, so execution_optimistic is true and health is 206",
    "not kept": "ours keeps blocks since its checkpoint and the state of the head and of some finalized slots; theirs keeps or rebuilds more",
    "wording": "same status, other words in the message of the refusal",
    "own facts": "facts of the node itself (version, identity, peers): the form is compared, not the values",
    "no client behind": "theirs names its execution client, ours has none",
    "few columns": "ours keeps the columns of its custody only, too few to put blobs together",
    "own columns": "each node keeps the columns of its own custody; those that both keep are compared",
    "router": "theirs answers an id it cannot read, or a route it does not have, with 400 or 404 of its router; ours says which it is",
}


def judge(case, ours, theirs, standalone):
    name, kind = case["path"], case.get("kind", "same")
    (status, heads, raw), (status2, heads2, raw2) = ours, theirs
    if kind == "status":
        if status == status2:
            return "same", []
        if standalone and (status, status2) == (206, 200):
            return "optimistic", []
        return "different", ["status %d, theirs %d" % (status, status2)]
    if status != status2:
        text = parsed(raw) or {}
        message = text.get("message", "") if isinstance(text, dict) else ""
        if status == 404 and status2 == 200 and ("this node keeps" in message or "kept" in message or "has moved on" in message or case.get("old")):
            return "not kept", []
        if status == 500 and status2 == 200 and "columns" in message:
            return "few columns", []
        if case.get("bad") and status in (200, 400, 404) and status2 in (400, 404, 405):
            return "router", []
        return "different", ["status %d, theirs %d: %s | %s" % (status, status2, raw[:160], raw2[:160])]
    if case.get("accept") == SSZ and status == 200:
        notes = []
        if raw != raw2:
            notes.append("bytes differ: %d, theirs %d" % (len(raw), len(raw2)))
        if heads.get("eth-consensus-version") != heads2.get("eth-consensus-version"):
            notes.append("Eth-Consensus-Version %s, theirs %s" % (heads.get("eth-consensus-version"), heads2.get("eth-consensus-version")))
        if not heads.get("content-type", "").startswith(SSZ):
            notes.append("content type %s" % heads.get("content-type"))
        return ("different" if notes else "same"), notes
    left, right = parsed(raw), parsed(raw2)
    if left is None or right is None:
        return ("same", []) if raw == raw2 else ("different", ["not JSON: %s | %s" % (raw[:120], raw2[:120])])
    if status != 200:
        if left == right:
            return "same", []
        if left.get("code") == right.get("code"):
            return ("router" if case.get("bad") else "wording"), ["%s | %s" % (left.get("message"), right.get("message"))]
        return "different", ["%s | %s" % (raw[:160], raw2[:160])]
    if kind == "shape":
        if "execution_client" in (right.get("data") or {}) and "execution_client" not in (left.get("data") or {}):
            right["data"].pop("execution_client")
            verdict = "no client behind"
        else:
            verdict = "own facts"
        notes = []
        same_shape(shape(left), shape(right), "", notes)
        return (verdict if not notes else "different"), notes[:6]
    verdict = "same"
    if kind == "columns" and isinstance(left.get("data"), list) and isinstance(right.get("data"), list):
        theirs_by = {item.get("index"): item for item in right["data"]}
        both = [item for item in left["data"] if item.get("index") in theirs_by]
        if len(both) < len(left["data"]) or len(both) < len(right["data"]):
            verdict = "own columns"
            if not both and left["data"] and right["data"]:
                return "different", ["no column that both keep"]
        left["data"], right["data"] = both, [theirs_by[item.get("index")] for item in both]
    if standalone:
        marks = [(left, right)]
        if isinstance(left.get("data"), list) and isinstance(right.get("data"), list):
            marks += [(a, b) for a, b in zip(left["data"], right["data"]) if isinstance(a, dict) and isinstance(b, dict)]
        if isinstance(left.get("data"), dict) and isinstance(right.get("data"), dict):
            marks.append((left["data"], right["data"]))
        for mine, other in marks:
            for key in ("execution_optimistic", "is_optimistic", "el_offline"):
                if key in mine and key in other and mine[key] is True and other[key] is False:
                    other[key] = True
                    verdict = "optimistic"
    for key in case.get("skip", []):
        for value in (left.get("data"), right.get("data")):
            if isinstance(value, dict):
                value.pop(key, None)
    notes = []
    differences(left, right, "", notes, 6)
    if heads.get("eth-consensus-version") != heads2.get("eth-consensus-version"):
        notes.append("Eth-Consensus-Version %s, theirs %s" % (heads.get("eth-consensus-version"), heads2.get("eth-consensus-version")))
    if verdict == "optimistic" and kind == "columns" and both and len(both) < max(len(parsed(raw)["data"]), len(parsed(raw2)["data"])):
        verdict = "own columns"
    return (verdict if not notes else "different"), notes


def pinned(ours, theirs, back):
    for _ in range(40):
        head = data_of(ours, "/eth/v1/beacon/headers/head")
        if head is None:
            time.sleep(2)
            continue
        slot, root = int(head["header"]["message"]["slot"]), head["root"]
        seen = data_of(theirs, "/eth/v1/beacon/blocks/%d/root" % slot)
        if seen is not None and seen["root"] == root:
            return slot, root, head["header"]["message"]
        time.sleep(3)
    sys.exit("the two nodes did not agree on a head in two minutes")


def block_cases(ids):
    cases = []
    for name, key in [("a slot", "slot"), ("a root", "root"), ("an older slot", "older"), ("an older root", "older_root"), ("finalized", "final_slot")]:
        id = ids[key]
        cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers/%s" % id})
        cases.append({"group": "beacon blocks", "path": "/eth/v2/beacon/blocks/%s" % id})
        cases.append({"group": "beacon blocks", "path": "/eth/v2/beacon/blocks/%s" % id, "accept": SSZ})
        cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/blocks/%s/root" % id})
        cases.append({"group": "beacon blocks", "path": "/eth/v2/beacon/blocks/%s/attestations" % id})
    for id in ["finalized", "justified"]:
        cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/blocks/%s/root" % id, "moving": True})
        cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers/%s" % id, "moving": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers/genesis", "old": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/blocks/%d/root" % ids["ancient"], "old": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?slot=%d" % ids["slot"]})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?parent_root=%s" % ids["parent"]})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?slot=%d&parent_root=%s" % (ids["slot"], ids["parent"])})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?slot=%d&parent_root=%s" % (ids["slot"], ids["root"])})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?slot=%d" % ids["future"]})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?parent_root=%s" % ids["unknown"]})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?slot=abc", "bad": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v1/beacon/headers?nonsense=1&slot=%d" % ids["slot"]})
    if ids.get("missed") is not None:
        for path in ["/eth/v1/beacon/headers/%d", "/eth/v2/beacon/blocks/%d", "/eth/v1/beacon/blocks/%d/root", "/eth/v1/beacon/headers?slot=%d"]:
            cases.append({"group": "beacon blocks", "path": path % ids["missed"]})
    for id, bad in [(str(ids["future"]), False), (ids["unknown"], False), ("nonsense", True), ("0x12", True), ("-1", True), ("18446744073709551616", True)]:
        for path in ["/eth/v1/beacon/headers/%s", "/eth/v2/beacon/blocks/%s", "/eth/v1/beacon/blocks/%s/root", "/eth/v2/beacon/blocks/%s/attestations"]:
            cases.append({"group": "beacon blocks", "path": path % id, "bad": bad})
    for id in [ids["slot"], ids["slot"] - 1, ids["slot"] - 2]:
        cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/blobs/%d" % id})
        cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/blob_sidecars/%d" % id})
        cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/execution_payload_envelopes/%d" % id})
        cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/execution_payload_envelopes/%d" % id, "accept": SSZ})
        cases.append({"group": "debug", "path": "/eth/v1/debug/beacon/data_column_sidecars/%d" % id, "kind": "columns"})
    cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/blobs/%d?versioned_hashes=0x01" % ids["slot"], "bad": True})
    cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/blobs/%d" % ids["future"]})
    cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/execution_payload_envelopes/%s" % ids["unknown"]})
    cases.append({"group": "beacon blobs", "path": "/eth/v1/beacon/execution_payload_envelopes/nonsense", "bad": True})
    cases.append({"group": "debug", "path": "/eth/v1/debug/beacon/data_column_sidecars/%d?indices=nonsense" % ids["slot"], "bad": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v2/beacon/blocks/%d" % ids["slot"], "accept": "text/html", "bad": True})
    cases.append({"group": "beacon blocks", "path": "/eth/v2/beacon/blocks/%d" % ids["slot"], "accept": SSZ + ";q=0.4," + JSON + ";q=0.9"})
    return cases


def state_cases(ids, whole, state):
    s, cases = ids["slot"], []
    add = lambda path, **more: cases.append(dict({"group": "beacon states", "path": "/eth/v1/beacon/states/" + path, "state": True}, **more))
    some = ",".join(str(index) for index in ids["validators"])
    for id in [str(s), ids["state_root"]]:
        add("%s/root" % id)
        add("%s/fork" % id)
        add("%s/finality_checkpoints" % id)
        add("%s/validators?id=%s" % (id, some))
        add("%s/validator_balances?id=%s" % (id, some))
    add("%d/validators?id=%s&status=active" % (s, some))
    add("%d/validators?id=%s&status=exited,pending_queued" % (s, some))
    add("%d/validators?id=%s&status=withdrawal_possible&status=active_ongoing" % (s, some))
    add("%d/validators?id=%s,%s" % (s, ids["pubkey"], ids["validators"][0]))
    add("%d/validators?id=%d" % (s, 2 ** 40))
    add("%d/validators?id=abc" % s, bad=True)
    add("%d/validators?status=nonsense" % s, bad=True)
    add("%d/validators/%d" % (s, ids["validators"][1]))
    add("%d/validators/%s" % (s, ids["pubkey"]))
    add("%d/validators/%d" % (s, 2 ** 40))
    add("%d/validators/0x%s" % (s, "ab" * 48))
    add("%d/validators/abc" % s, bad=True)
    add("%d/validator_balances?id=%s" % (s, ids["pubkey"]))
    add("%d/validators" % s, body={"ids": [str(index) for index in ids["validators"]] + [ids["pubkey"]], "statuses": ["active"]})
    add("%d/validators" % s, body={"ids": [str(ids["validators"][0])]})
    add("%d/validators" % s, body={"ids": ["abc"]}, bad=True)
    add("%d/validator_balances" % s, body=[str(index) for index in ids["validators"]])
    add("%d/validator_identities" % s, body=[str(index) for index in ids["validators"]] + [ids["pubkey"]])
    epoch = s // ids["per_epoch"]
    add("%d/committees?slot=%d" % (s, s))
    add("%d/committees?slot=%d&index=0" % (s, s))
    add("%d/committees?epoch=%d&index=1&slot=%d" % (s, epoch, epoch * ids["per_epoch"]))
    add("%d/committees?epoch=%d&slot=%d" % (s, epoch - 1, (epoch - 1) * ids["per_epoch"] + 3))
    add("%d/committees?epoch=%d&slot=%d" % (s, epoch + 1, (epoch + 1) * ids["per_epoch"] + 5))
    add("%d/committees?epoch=%d" % (s, epoch + 2), bad=True)
    add("%d/committees?epoch=%d" % (s, epoch - 3), old=True)
    add("%d/committees?slot=%d" % (s, s + 4096), bad=True)
    add("%d/committees?index=100000" % s, bad=True)
    add("%d/committees?epoch=x" % s, bad=True)
    add("%d/sync_committees" % s)
    add("%d/sync_committees?epoch=%d" % (s, epoch))
    add("%d/sync_committees?epoch=%d" % (s, epoch + 256))
    add("%d/sync_committees?epoch=%d" % (s, epoch + 1024), bad=True)
    add("%d/randao" % s)
    add("%d/randao?epoch=%d" % (s, epoch))
    add("%d/randao?epoch=%d" % (s, epoch - 7))
    add("%d/randao?epoch=%d" % (s, epoch + 1), bad=True)
    for name in ["pending_deposits", "pending_partial_withdrawals", "pending_consolidations", "proposer_lookahead", "builder_pending_payments", "builder_pending_withdrawals", "ptc"]:
        add("%d/%s" % (s, name))
        add("%d/%s" % (s, name), accept=SSZ)
    add("%d/ptc?slot=%d" % (s, s + 3))
    add("%d/ptc?slot=%d" % (s, s + 9999), bad=True)
    if whole:
        add("%d/validators" % s)
        add("%d/validators?status=active_ongoing" % s)
        add("%d/validator_balances" % s)
        add("%d/committees" % s)
    if whole or state:
        cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/states/%d" % s, "accept": SSZ, "state": True})
    if whole:
        cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/states/%d" % s, "state": True})
    cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/states/%d" % ids["future"], "state": True})
    cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/states/nonsense", "bad": True})
    cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/heads", "moving": True})
    for id, bad in [("finalized", False), ("justified", False), ("genesis", False), (str(ids["older"]), False), (str(ids["future"]), False), (ids["unknown"], False), ("nonsense", True), ("0x12", True)]:
        for name in ["root", "fork", "finality_checkpoints", "validators?id=1"]:
            add("%s/%s" % (id, name), bad=bad, moving=id in ("finalized", "justified"), old=id in ("genesis",))
    between = [ids["older"]] + ([ids["missed"]] if ids.get("missed") is not None else [])
    for slot in between:
        for name in ["validators?id=%s" % some, "validator_balances?id=%s" % some, "validators/%d" % ids["validators"][1], "sync_committees", "randao", "pending_deposits", "pending_partial_withdrawals", "pending_consolidations", "proposer_lookahead", "committees?slot=%d" % slot, "finality_checkpoints", "root"]:
            add("%d/%s" % (slot, name))
        add("%d/pending_deposits" % slot, accept=SSZ)
        if state:
            cases.append({"group": "debug", "path": "/eth/v2/debug/beacon/states/%d" % slot, "accept": SSZ, "state": True})
    return cases


def other_cases(ids):
    cases = []
    for path in ["/eth/v1/node/version", "/eth/v2/node/version", "/eth/v1/node/identity", "/eth/v1/node/peers", "/eth/v1/node/peers?state=connected&direction=outbound", "/eth/v1/node/peer_count"]:
        cases.append({"group": "node", "path": path, "kind": "shape"})
    cases.append({"group": "node", "path": "/eth/v1/node/syncing", "skip": ["head_slot", "sync_distance"]})
    cases.append({"group": "node", "path": "/eth/v1/node/health", "kind": "status"})
    cases.append({"group": "node", "path": "/eth/v1/node/peers/nonsense", "bad": True})
    for path in ["/eth/v1/config/spec", "/eth/v1/config/fork_schedule", "/eth/v1/config/deposit_contract", "/eth/v1/beacon/genesis"]:
        cases.append({"group": "config", "path": path})
    cases.append({"group": "config", "path": "/eth/v1/config/nonsense", "bad": True})
    cases.append({"group": "config", "path": "/eth/v9/beacon/genesis", "bad": True})
    cases.append({"group": "config", "path": "/nonsense", "bad": True})
    return cases


def main():
    parser = argparse.ArgumentParser(description="asks our Beacon API and another one the same questions and says where the answers differ")
    parser.add_argument("ours")
    parser.add_argument("theirs")
    parser.add_argument("--rate", type=float, default=1.0, help="most requests a second to theirs")
    parser.add_argument("--only", default="", help="part of a group's name or of a path")
    parser.add_argument("--standalone", action="store_true", help="ours has no execution client behind it")
    parser.add_argument("--whole", action="store_true", help="also ask for every validator and every committee")
    parser.add_argument("--state", action="store_true", help="also ask for the whole state of the head as SSZ")
    parser.add_argument("--show", type=int, default=40)
    args = parser.parse_args()
    ours, theirs = Side(args.ours, 0), Side(args.theirs, args.rate)
    spec = data_of(ours, "/eth/v1/config/spec") or sys.exit("ours does not answer")
    per_epoch = int(spec["SLOTS_PER_EPOCH"])

    def ids_now():
        slot, root, message = pinned(ours, theirs, 0)
        ids = {"slot": slot, "root": root, "parent": message["parent_root"], "state_root": message["state_root"], "per_epoch": per_epoch}
        ids["future"], ids["unknown"], ids["ancient"] = slot + 100000, "0x" + "ee" * 32, per_epoch * 3
        final = data_of(ours, "/eth/v1/beacon/headers/finalized")
        ids["final_slot"] = int(final["header"]["message"]["slot"]) if final else slot
        older = None
        for back in range(3, 40):
            older = data_of(ours, "/eth/v1/beacon/headers/%d" % (slot - back))
            if older is not None:
                break
        ids["older"], ids["older_root"] = int(older["header"]["message"]["slot"]), older["root"]
        ids["missed"] = None
        for back in range(1, 4 * per_epoch):
            status, _, raw = ours.ask("/eth/v1/beacon/blocks/%d/root" % (slot - back))
            if status == 404:
                if b"this node keeps" not in raw:
                    ids["missed"] = slot - back
                break
        count = len((data_of(ours, "/eth/v1/beacon/states/%d/validator_balances" % slot) or [])) if args.whole else 1500
        ids["validators"] = [0, 7, count // 2, max(count - 1, 8)]
        one = data_of(ours, "/eth/v1/beacon/states/head/validators/11")
        ids["pubkey"] = one["validator"]["pubkey"] if one else "0x" + "00" * 48
        return ids

    counts, shown, notes_of = {}, 0, {}
    for attempt in range(6):
        ids = ids_now()
        cases = other_cases(ids) + block_cases(ids) + state_cases(ids, args.whole, args.state)
        cases = [case for case in cases if args.only in case["group"] or args.only in case["path"]]
        mine = [ours.ask(case["path"], case.get("accept", JSON), case.get("body")) for case in cases]
        after = data_of(ours, "/eth/v1/beacon/headers/head")
        if after is not None and after["root"] == ids["root"]:
            break
        print("the head moved while ours was asked; again", file=sys.stderr)
    else:
        sys.exit("ours never held one head for the time of all questions")
    print("pinned at slot %d %s, %d questions" % (ids["slot"], ids["root"], len(cases)))
    failed = False
    for case, answer in zip(cases, mine):
        other = theirs.ask(case["path"], case.get("accept", JSON), case.get("body"))
        for wait in (2, 6, 20):
            if other[0] != 0:
                break
            time.sleep(wait)
            other = theirs.ask(case["path"], case.get("accept", JSON), case.get("body"))
        verdict, notes = judge(case, answer, other, args.standalone)
        if verdict == "different" and case.get("moving"):
            answer = ours.ask(case["path"], case.get("accept", JSON), case.get("body"))
            other = theirs.ask(case["path"], case.get("accept", JSON), case.get("body"))
            verdict, notes = judge(case, answer, other, args.standalone)
        counts.setdefault(case["group"], {}).setdefault(verdict, 0)
        counts[case["group"]][verdict] += 1
        if verdict not in ("same", "optimistic") and shown < args.show:
            shown += 1
            how = "POST" if case.get("body") is not None else "GET"
            print("%s\t%s %s%s" % (verdict, how, case["path"], "\t(" + case["accept"] + ")" if case.get("accept") else ""))
            for note in notes:
                print("\t" + note)
        failed = failed or verdict == "different"
    for group, held in counts.items():
        print("%s: %s" % (group, ", ".join("%d %s" % (count, verdict) for verdict, count in sorted(held.items()))))
    for verdict in sorted({verdict for held in counts.values() for verdict in held} & set(EXPLAINED)):
        print("%s: %s" % (verdict, EXPLAINED[verdict]))
    print("asked ours %d times, theirs %d times" % (ours.count, theirs.count))
    sys.exit(1 if failed else 0)


main()
