"""Records testdata/mainnet_calls.json, the offline fixture of
`upstream::tests::mainnet_calls_after_osaka_run_on_proved_state`.

    python3 -I scripts/record-call-fixture.py https://eth.drpc.org testdata/mainnet_calls.json

The endpoint must answer eth_getProof at a block a few blocks behind its head, with no key
(ethereum-rpc.publicnode.com refuses eth_getProof). The script records the block, the result of
each eth_call, and the proofs and code of every account and slot that eth_createAccessList names.
The node can read more than the access list names. The test then fails, and prints a
`NOT RECORDED {request}` line for each proof it misses. Run the script with `--fill` while the
block is still in the endpoint's proof window: it runs the test and records each miss.
"""
import json, re, subprocess, sys, urllib.request

EMPTY_CODE = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
RPC, OUT = sys.argv[1], sys.argv[2]
LAG = 8


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, data=body, headers={"content-type": "application/json",
                                                          "user-agent": "fixture-recorder"})
    r = json.load(urllib.request.urlopen(req, timeout=30))
    if "error" in r:
        raise SystemExit(f"{method}: {r['error']}")
    return r["result"]


def prove(d, addr, slots, at):
    have = {s["key"] for s in d["proofs"].get(addr, {}).get("storageProof", [])}
    d["proofs"][addr] = p = rpc("eth_getProof", [addr, sorted(have | set(slots)), at])
    if p["codeHash"] != EMPTY_CODE and addr not in d["codes"]:
        d["codes"][addr] = rpc("eth_getCode", [addr, at])


def record():
    head = int(rpc("eth_blockNumber", []), 16)
    block = rpc("eth_getBlockByNumber", [hex(head - LAG), False])
    at = {"blockHash": block["hash"]}
    calls = [
        # USDC balanceOf(Binance 14): a proxy that delegatecalls its implementation.
        {"to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
         "data": "0x70a0823100000000000000000000000028c6c06298d514db089934071355e5743bf21d60"},
        # Chainlink ETH/USD latestRoundData(): a proxy over the aggregator.
        {"to": "0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419", "data": "0xfeaf968c"},
    ]
    d = {"block": block, "calls": calls, "proofs": {}, "codes": {}}
    for c in calls:
        c["from"] = "0x000000000000000000000000000000000000dead"
        args = {k: c[k] for k in ("from", "to", "data")}
        c["result"] = rpc("eth_call", [args, at])
        items = rpc("eth_createAccessList", [args, at])["accessList"]
        for addr in (c["from"], c["to"], block["miner"], "0x" + "00" * 20):
            items.append({"address": addr, "storageKeys": []})
        for item in items:
            prove(d, item["address"].lower(), item["storageKeys"], at)
    return d


def fill(d):
    for _ in range(10):
        out = subprocess.run(["cargo", "nextest", "run", "-p", "reth-pulsechain-lite", "--retries",
                              "0", "-E", "test(mainnet_calls_after)"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True).stdout
        misses = [json.loads(m) for m in re.findall(r"NOT RECORDED (\{.*\})", out)]
        if not misses:
            return
        for m in misses:
            addr, at = m["params"][0].lower(), m["params"][-1]
            prove(d, addr, m["params"][1] if m["method"] == "eth_getProof" else [], at)
        json.dump(d, open(OUT, "w"), indent=1)


d = json.load(open(OUT)) if "--fill" in sys.argv else record()
json.dump(d, open(OUT, "w"), indent=1)
if "--fill" in sys.argv:
    fill(d)
print("block", int(d["block"]["number"], 16), "accounts", len(d["proofs"]), "codes", len(d["codes"]))
