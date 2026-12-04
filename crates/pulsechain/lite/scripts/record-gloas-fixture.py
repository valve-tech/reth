import json, sys, urllib.request
U = "https://lodestar-sepolia.chainsafe.io"
def get(path):
    req = urllib.request.Request(U + path, headers={"accept": "application/json", "user-agent": "fixture-recorder"})
    return json.load(urllib.request.urlopen(req, timeout=30))
def strip_block(b):
    m = b["data"]["message"]; bid = m["body"]["signed_execution_payload_bid"]["message"]
    return {"version": b["version"], "execution_optimistic": b["execution_optimistic"], "finalized": b["finalized"],
            "data": {"message": {"slot": m["slot"], "parent_root": m["parent_root"], "body": {"signed_execution_payload_bid": {"message": {
                "parent_block_hash": bid["parent_block_hash"], "block_hash": bid["block_hash"]}}}}}}
root = get("/eth/v1/beacon/blocks/finalized/root")["data"]["root"]
best = None
for i in range(12):
    c = get(f"/eth/v2/beacon/blocks/{root}")
    p_root = c["data"]["message"]["parent_root"]
    env = get(f"/eth/v1/beacon/execution_payload_envelopes/{p_root}")
    size = len(json.dumps(env))
    if best is None or size < best[0]:
        best = (size, root, c, p_root, env)
    root = p_root
size, root, c, p_root, env = best
p = get(f"/eth/v2/beacon/blocks/{p_root}")
for k in ("signature",):
    env["data"].pop(k, None)
out = {"child_root": root, "child": strip_block(c), "parent_root": p_root, "parent": strip_block(p), "envelope": env}
json.dump(out, open(sys.argv[1], "w"), separators=(",", ":"))
pl = env["data"]["message"]["payload"]
print("child slot", c["data"]["message"]["slot"], "envelope bytes", size, "txs", len(pl["transactions"]), "block", int(pl["block_number"]), pl["block_hash"])
