#!/usr/bin/env bash
# Replays the execution-apis conformance tests against reth-lite (src/rpc/xapi.rs).
#
# Fetches the tests at a pinned commit, builds the geth they were generated with, starts it on
# the test chain on loopback, runs the ignored test, and stops geth. Needs git, go and cargo.
# XAPI_WORK sets the work folder (default: $TMPDIR/reth-lite-xapi).
set -euo pipefail

XAPI_COMMIT=ea956d3f4e433b6896d5d7b23fd0e6f96aef424c
# The go-ethereum version execution-apis/tools/go.mod pins at that commit.
GETH_VERSION=v1.17.11-0.20261125134423-bbafd66b66f5
HTTP_PORT=${XAPI_GETH_PORT:-18545}
WORK=${XAPI_WORK:-${TMPDIR:-/tmp}/reth-lite-xapi}
CRATE=$(cd "$(dirname "$0")/.." && pwd)

mkdir -p "$WORK"
if [ ! -d "$WORK/execution-apis/tests" ]; then
  git init -q "$WORK/execution-apis"
  git -C "$WORK/execution-apis" fetch -q --depth 1 https://github.com/ethereum/execution-apis.git "$XAPI_COMMIT"
  git -C "$WORK/execution-apis" checkout -q FETCH_HEAD
fi
TESTS=$WORK/execution-apis/tests
[ -x "$WORK/bin/geth" ] || GOTOOLCHAIN=auto GOBIN="$WORK/bin" go install "github.com/ethereum/go-ethereum/cmd/geth@$GETH_VERSION"

# A fresh chain each run: some cases would otherwise see blocks an earlier run added.
rm -rf "$WORK/gethdata"
GETH=("$WORK/bin/geth" --datadir "$WORK/gethdata" --state.scheme=path --networkid 3503995874084926)
"${GETH[@]}" init "$TESTS/genesis.json" > "$WORK/geth-init.log" 2>&1
"${GETH[@]}" import "$TESTS/chain.rlp" > "$WORK/geth-import.log" 2>&1
"${GETH[@]}" --nodiscover --maxpeers 0 --port 0 --authrpc.addr 127.0.0.1 --authrpc.port 0 \
  --http --http.addr 127.0.0.1 --http.port "$HTTP_PORT" --http.api eth,debug,net \
  > "$WORK/geth.log" 2>&1 &
GETH_PID=$!
trap 'kill $GETH_PID 2>/dev/null; wait $GETH_PID 2>/dev/null' EXIT

for _ in $(seq 60); do
  curl -sf -o /dev/null -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
    "http://127.0.0.1:$HTTP_PORT" && break
  sleep 1
done

cd "$CRATE"
XAPI_TESTS=$TESTS XAPI_GETH=http://127.0.0.1:$HTTP_PORT \
  cargo test -p reth-pulsechain-lite --lib rpc::xapi -- --ignored --nocapture
