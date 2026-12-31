# reth-lite

A small verifying node for edge boxes. It follows PulseChain (369 and 943) and Ethereum mainnet
and Sepolia (1 and 11155111); see [Ethereum mainnet and Sepolia](#ethereum-mainnet-and-sepolia). It has no chain database and no Engine API. It
takes the head from beacon REST APIs and, by default, has a static peer confirm it. It fetches
state on demand over `snap/1` and answers a fixed JSON-RPC method list on loopback. It verifies
state, code, bodies and receipts against the roots of that head (Merkle proofs, code hashes, body
and receipt roots). It cannot verify the head itself: read the [trust model](#trust-model).

For each mode, what the node proves, what it trusts, and what a hostile source can do, read
[TRUST-MODEL.md](TRUST-MODEL.md).

```
install -d -m 700 /etc/reth-lite
install -m 600 /dev/null /etc/reth-lite/beacon-urls
$EDITOR /etc/reth-lite/beacon-urls   # one URL per line: https://beacon.example/<key>/369

reth-lite --chain=369 --datadir=/var/lib/reth-lite \
  --http.addr=127.0.0.1 --http.port=8545 --metrics.addr=127.0.0.1:9001 \
  --beacon.url-file=/etc/reth-lite/beacon-urls \
  --finalized.url=https://checkpoint.pulsechain.com \
  --state.on-miss=error-and-warm --peer=enode://<node-id>@203.0.113.7:30303
```

Put a beacon URL that holds a key in `--beacon.url-file`, not in `--beacon.url`. Any local user can
read a command line from `ps` or `/proc/<pid>/cmdline`, and the shell keeps it in its history. The
node warns at start when the file is group- or world-readable. On chain 943 give your own
`--finalized.url`: the built-in anchor serves 369 only.

The `--peer` must serve `snap/1`. A pulse-reth peer needs `--pulsechain.snap1`, which is off by
default. go-pulse serves `snap/1` unless it runs with `--snapshot=false`. With a peer that does not
serve it, the node follows heads, but every read outside held state fails.

The full node must also trust the lite node. reth-lite only dials out, so it is an inbound peer of
the full node. When the full node's inbound slots are full, it refuses the lite node, and it can
drop it at random to rotate its peers. At start reth-lite logs its record, `enode://<id>@...`. On
a pulse-reth peer, pass `--trusted-peers=enode://<id>@<lite node IP>:30303`. pulse-reth matches a
trusted peer by its id and keeps it past the inbound limit.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--chain` | `369` | `369` or `943` (PulseChain), `1` or `11155111` (Ethereum mainnet or Sepolia) |
| `--datadir` | `reth-lite-data` | node key and the on-disk store; with `--head.verify=sync-committee` also `sync-committee.ssz`, the light-client store |
| `--http.addr` / `--http.port` | `127.0.0.1` / `8545` | JSON-RPC; the address must be loopback or the node exits non-zero |
| `--http.api` | `eth,net,web3` | namespaces the JSON-RPC port serves, read as reth's `--http.api`: `all`, `none` (or empty), or a comma separated list of `eth`, `net` and `web3`. A method of a namespace left out answers `-32601` `method not served`, as an unlisted one. reth's other modules (`admin`, `txpool`, `debug`, ...) do not exist here, and the node refuses to start when one is named |
| `--metrics.addr` | `127.0.0.1:9001` | `IP:port` for Prometheus text, answered to a `GET` on any path; a host name is refused. The listener decides the `Host` check for each connection, by the address that the connection reached. A connection to a loopback address has the RPC's `Host` check (HTTP 403), also when the listener binds `0.0.0.0` or `[::]`. A connection to any other address takes any `Host`, so a scraper can use the node's DNS name. It serves at most 16 connections at once, and it closes a connection that sends no request for 10 s or stays open for 30 s. The node warns at start when the address is not loopback: the metrics show the head, the peers and the request counts, so put a firewall in front of a public address |
| `--beacon.url` | none | beacon base URL, repeatable. The whole URL is a secret: logs show only the scheme and the host. For a domain name with more than two labels they show only the last two, as `https://*.example.com`; an IP address or `localhost` shows in full. A key goes in the path or the query; every request keeps both. A URL with a fragment is refused, because no request carries it |
| `--beacon.url-file` | none | file with one beacon base URL per line, read in order; blank lines and `#` lines are skipped. Keeps a key out of the command line; use mode `600`. Exclusive with `--beacon.url` |
| `--beacon.quorum` | a majority (more than half the URLs), or `1` with `--head.verify=sync-committee` | beacons that must agree on a head. Only a majority of the URLs tolerates a hostile minority; a smaller quorum lets that many sources set the head alone, and the node warns at start. With `--head.verify=quorum` and `--head.confirm=none`, a quorum of `1` leaves the first block unconfirmed: see `--head.confirm`. With `--head.verify=sync-committee` the node refuses a value above `1`: the committee's signature decides the head, so a quorum adds no check |
| `--beacon.poll` | the chain's slot grid, `10s` on a chain without one | poll interval when there is no event stream; at least `1s`. Unset: `headers/head` is read 0.5 s into each slot, then every 0.5 s up to 3 s, then every 2 s, until the source has the slot's block. The slots come from the chain's genesis and slot time (369 and 943: 10 s slots; 1 and 11155111: 12 s slots) |
| `--finalized.url` | `https://checkpoint.pulsechain.com` on 369; `https://mainnet.checkpoint.sigp.io` on 1; `https://checkpoint-sync.sepolia.ethpandaops.io` on 11155111; none on 943 | finalized anchor source; on 943 the node refuses to start without it (or `--finalized.url-file`) |
| `--finalized.url-file` | none | file holding the one finalized anchor URL; blank lines and `#` lines are skipped. Exclusive with `--finalized.url` |
| `--finalized.recheck` | `10m` | maximum time between anchor checks; at least `30s` |
| `--state.on-miss` | `fetch` | `error`, `error-and-warm` or `fetch` |
| `--state.hot-set` | `0` | re-fetch the N most read accounts and slots after each head, at most 65536, hottest first; a new head ends the pass, so a set larger than one block can fetch refreshes only its leaders |
| `--cache.size` | 25% of memory, `64MB` to `1GB` | in-memory verified cache. The memory found is the process's cgroup memory limit (on cgroup v2 the lower of `memory.max` and `memory.high`, systemd's `MemoryMax=` and `MemoryHigh=`), or physical RAM when no limit is set or the limit is above it; when neither can be read, the default is `1GB`. The fixed budgets are twice the held-body budget (see Notes), 32 MiB of receipts and 256 MiB for the runtime, the network and the EVM. The node counts the cache at its heap bound, 1.2 times the size. A size given here wins, but the node refuses to start when that bound plus the fixed budgets is more than the memory found. The default is cut to fit, so it can be below `64MB`; when the fixed budgets alone do not fit, the default is `0` and the node logs a warning, and only `0` is taken here. The limit counts each value plus 384 bytes of bookkeeping per entry, and the cache's heap stays within about 1.2 times this value, so a `1GB` cache takes at most about 1.2 GiB. `0` turns the memory cache off: every read goes to disk |
| `--disk.limit` | `3GB` | disk limit for the state store (`<datadir>/store`) and the receipt store (`<datadir>/receipts`, a quarter of the limit; the state store keeps the rest); at least `22MB`. A bare number is bytes |
| `--peer` | none | static `snap/1` peer enode, repeatable; always kept and tried before discovered peers. The peer must serve `snap/1` (pulse-reth needs `--pulsechain.snap1`). The node keeps a static peer that does not, and logs a warning when it does not answer the probe (see Notes). The host must be an IP address: a host name is refused. `--head.confirm=peer`, the default with `--head.verify=quorum`, needs at least one |
| `--discovery` | `on` without `--peer`, `off` with `--peer` | `on` or `off`: discv4 and DNS discovery from the chain's boot nodes (PulseChain's, or reth's Ethereum lists). With `on`, the node also dials the peers it remembered (see "Remembered peers"). With `off` it dials only the `--peer` nodes and the built-in ones, and it neither reads nor writes the remembered peers file |
| `--built-in-peers` | `on` | `on` or `off`: the chain's built-in static peers (`src/config.rs`, `built_in_enodes`) are dialed beside any `--peer`, as static peers. The list is empty today. A built-in peer serves state only: it never confirms a head, so `--head.confirm=peer` still needs a `--peer`. `off` leaves the list out |
| `--max-peers` | `8` | most discovered peers kept connected. Each static `--peer` has a slot of its own on top; while one is not connected, a discovered peer can take its slot |
| `--head.confirm` | `peer` with `--head.verify=quorum`, `none` with `--head.verify=sync-committee` | `peer`: a static `--peer` must report a new head's hash before the node follows it, so `peer` needs a `--peer` (a built-in peer does not count), in either mode; `none`: the beacon quorum alone decides the head, or with `--head.verify=sync-committee` the committee's signature. With `none`, two starts have nothing but the anchor to confirm the first block, and the node seeds from the anchor alone: `--beacon.quorum 1` in quorum mode, and in sync-committee mode a bootstrap at the anchor's root (no pin, no `--checkpoint` and no saved store). It still starts, but it logs `UNCONFIRMED START` at warn level, logs `UNCONFIRMED SEED` with the block hash when it seeds, and sets `lite_unconfirmed_start` to 1. See the trust model |
| `--head.verify` | `quorum` | `quorum`: `--beacon.quorum` sources choose the head; `sync-committee`: opt-in light-client verification (see `SYNC-COMMITTEE-DESIGN.md`). It needs a source with lighthouse-pulse `--light-client-server` and refuses to start without one. A head is then a block whose header the sync committee signed, and a verified finality update moves finality. The node keeps its light-client store in `<datadir>/sync-committee.ssz`. It writes the file atomically on a committee change or a finality move, at most once every 10 minutes. A restart uses the file when it is for this chain and its finalized header is within the checkpoint's limit (30 days on PulseChain, 14 days on 1, 1 day on 11155111): the node then catches up with `light_client/updates` and does not bootstrap again. A damaged, stale or wrong-chain file is ignored with a warning, and the node bootstraps. After the seed an anchor that disagrees with the verified chain is logged and counted, and does not halt serving |
| `--checkpoint` | the root pinned for 369 (slot 11486912) and 1 (slot 15985824); none on 943 and 11155111 | trusted finalized beacon block root (`0x` hex) that the first `--head.verify=sync-committee` bootstrap proves the first committee from. It wins over the pin, and a usable `sync-committee.ssz` wins over both. The node refuses a root or a pin whose block is older than the chain's limit: 30 days on PulseChain, 14 days on 1 and 1 day on 11155111 (inside Ethereum's weak-subjectivity period). The error says how to get a fresh one. An expired pin is replaced at start when a second source confirms the anchor's finalized root (see "Checkpoint" under Ethereum mainnet and Sepolia). Without a pin or this flag (943 today) the anchor's finalized root decides the first committee, and the node warns. With `--head.confirm=none` too, that is an unconfirmed start: see the trust model. Refused without `--head.verify=sync-committee` |
| `--head.max-age` | `60s` | latest and state reads answer `-32000` `head is stale` when the head is older than this, or has not moved for this long; at least `20s`, and the node warns when it is not above one slot (`10s` on PulseChain, `12s` on Ethereum) plus `--beacon.poll`, or two slots with `--head.verify=sync-committee` |
| `--snap.probe-timeout` | `3s` | how long a newly connected `snap/1` peer has to answer its first request, a probe that an honest server answers at once (see Notes). A discovered peer that answers neither the probe nor any other request in this time loses its session; a static `--peer` is kept, with a warning. Above `0` |
| `--upstream.url` | none | JSON-RPC URL of an upstream state source, repeatable. Opt-in. The node fetches state from it with batched `eth_getProof` and `eth_getCode` at the block named by hash, and verifies every answer against that block's state root, as it does a peer's: see "Upstream state sources" below. The whole URL is a secret, as `--beacon.url`'s: logs and errors show only the scheme and the host. A URL with a fragment is refused |
| `--upstream.url-file` | none | file with one upstream URL per line, read in order; blank lines and `#` lines are skipped. Keeps a key out of the command line; use mode `600`. Exclusive with `--upstream.url` |
| `--upstream.mode` | `fallback` with an upstream URL on 369 and 943; `only` on 1 and 11155111 | `fallback`: state comes from peers, and from the upstreams when no state peer is connected or the peers do not serve it; `only`: from the upstreams alone. Refused without an upstream URL. Receipts always come from peers |
| `--rpc.evmtimeout` | `5s` | EVM time limit of one `eth_call` or `eth_estimateGas`; `0` sets no limit. The text and the default are as geth's `--rpc.evmtimeout` for `eth_call`. The limit on `eth_estimateGas` is reth-lite's: geth bounds an estimate by the gas cap only. It covers the EVM time of one run over the state held, not the state fetches between runs, and for `eth_estimateGas` the whole search |

DNS discovery reads the system nameservers. When the system config cannot be read, for example on macOS when one nameserver has a zone such as `fe80::1%en0`, the node queries the other nameservers in `/etc/resolv.conf` and logs the skipped ones. It never adds a nameserver of its own. With no usable nameserver, DNS discovery is off and discv4 still runs.

Sizes take the forms of pulse-reth's size flags, because reth-lite uses the same parser. Durations take the forms of pulse-reth's humantime flags, such as `--engine.state-root-task-timeout`:

* A size is a whole number with an optional unit `B KB MB GB TB`, in any case, with or without a space: `512MB`, `16 MB`, `3gb`. The units are binary, so `1GB` is 2^30 bytes. No unit means bytes. Fractions and `KiB MiB GiB` are refused, and so is a size above 2^64 - 1 bytes (2^32 - 1 on a 32-bit host).
* A duration is a [humantime](https://docs.rs/humantime) duration: `250ms`, `10s`, `90sec`, `10m`, `2min`, `1h 30m`, `1d`. A number other than `0` needs a unit, and units are case-sensitive: `m` is minutes, `M` months. Each duration flag takes at most `24h`. Some pulse-reth duration flags read a bare number as seconds, for example `--txpool.lifetime 10800`; reth-lite refuses it, so write `10800s` or `3h`.

## Methods, errors and metrics

* Served: `eth_blockNumber eth_chainId net_version eth_syncing eth_getBalance
  eth_getTransactionCount eth_getCode eth_getStorageAt eth_call eth_estimateGas
  eth_getBlockByNumber eth_getBlockByHash eth_getBlockTransactionCountBy{Number,Hash}
  eth_getUncleCountByBlock{Hash,Number} eth_getTransactionByHash
  eth_getTransactionByBlock{Hash,Number}AndIndex eth_getTransactionReceipt
  eth_getBlockReceipts eth_gasPrice eth_maxPriorityFeePerGas eth_feeHistory
  eth_getLogs eth_sendRawTransaction web3_clientVersion web3_sha3 net_listening
  net_peerCount eth_accounts eth_mining eth_hashrate`. Everything else is `-32601`
  `method not served`.
* Transactions: the node keeps no pool. `eth_sendRawTransaction` decodes the transaction and
  recovers its sender. It makes the checks geth's pool makes before it takes a transaction:
  the gas limit is at most the head's, the tip at most the fee cap, the gas limit at least the
  intrinsic gas, and a creation's init code at most 49,152 bytes. As geth, it takes a fee cap
  below the base fee. It reads the sender's account at the head, verified as any state read,
  and refuses a nonce below the account's or a cost above its balance. A later nonce is sent:
  a peer's pool keeps it until the gap fills. Then the node sends the transaction once, in an
  eth/68 `Transactions` message, to at most 8 connected peers, the `--peer` nodes first, and
  answers its hash. A transaction sent in the last 5 minutes (at most 4096 of them) answers its
  hash and is not sent again. Nothing confirms that a peer took it: ask a node with a pool for its state.
  When the sender's account cannot be read, the node sends nothing and answers the read's
  error: the miss in `error` and `error-and-warm` (which fetches the account for a retry),
  or `state unavailable` in `fetch`.
* Fee history: `eth_feeHistory` with `rewardPercentiles` reads each block's receipts through
  the receipt path above, so the rewards come from receipts checked against the block's
  receipts root. On 943 a reward is geth's: the effective tips of the block's transactions,
  lowest first, each weighted by the gas it used, read at each percentile of the block's gas
  used. On 369 it is rpc.pulsechain.com's (see fee estimates below). A block without
  transactions rewards `0x0` and needs no receipts. As for `eth_getLogs`, a set
  the request fetches is kept in the wide receipt cache. With percentiles the history covers at
  most the newest 32 blocks, the sets the wide cache keeps, so a repeat reads them. That 32 is a count clamp,
  not the peer limit: stored blocks never count toward the peer limit, and the clamp stays because lifting it
  would change the answer for a longer history; as geth
  truncates a long history, `oldestBlock` then says where it starts. In `error` and
  `error-and-warm`, each block with transactions whose receipts are not held counts in the
  miss.
* Node answers: `web3_clientVersion` is `reth-lite/v` and the version that `--version`
  prints. `net_peerCount` is the number of connected eth peers. `net_listening` is `true`.
  The node holds no keys and does not mine, so `eth_accounts` is `[]`, `eth_mining` is
  `false` and `eth_hashrate` is `0x0`. These, `eth_chainId`, `net_version` and `web3_sha3`
  read no block, so they answer before the first head and while the node is halted.
* Logs: `eth_getLogs` takes geth's filter: `blockHash`, or `fromBlock` and `toBlock` (both
  `latest` by default), `address` (one or a list) and `topics` (each position null, one topic
  or a list; a null in a list matches anything). It reads held blocks only. A block whose
  header bloom cannot hold a match is skipped. The receipts of the others come through the
  receipt path above, so every log is checked against its block's receipts root, and in
  `error` and `error-and-warm` a block whose receipts are not held counts in the miss. As
  geth, the tags resolve first; then a `fromBlock` above the `toBlock` gets `-32602` `invalid
  block range params`, a `fromBlock` below the lowest held block gets the pruned-history error
  below, and a `toBlock` above the head gets `-32602` `block range extends beyond current head
  block`. One request
  reads the receipts the node holds, and fetches those of at most 32 other blocks with
  transactions whose bloom matches. It keeps a set it fetched in the wide receipt cache, where it
  pushes out only other wide sets, never the sets single reads use. Concurrent reads of one block,
  of any kind, share one fetch, which keeps its set as a narrow read does when one joins. At
  most 16 wide reads of a block wait on fetches at once across all requests. A fetch runs only
  while a read waits on it. An answer of more than 256 logs or
  64 KiB of log data is rendered under a render permit, as a large receipt is.
* Uncle counts: PulseChain blocks have no uncles, so a held block answers `0x0`. A block not
  held is `null`, as geth answers it.
* Miss: `-32046` `state not verified locally`, `data: {"missing": N}`, in `error` and
  `error-and-warm` for state not held, and for the receipts of a held block whose receipts are
  not held. Reverts are normal answers. Blocks above the head and unknown block hashes, with
  their counts and receipts, and unknown transactions are `null`, as reth.
* Pruned history: a block number below the lowest held block answers reth's `4444`
  `pruned history unavailable: requested N, earliest available M`. `M` is the lowest held
  block. State reads answer the same for a block more than 120 blocks below the head, by number
  or by hash, and `M` is then the lowest block whose state the node serves.
* Block tags: `pending` is `latest`. The node has no transaction pool, so a pending nonce or
  balance is the confirmed one; ask the node that holds your pending transactions. As reth,
  `earliest` is the earliest available block: the lowest held block, not genesis.
* Fee estimates: `eth_maxPriorityFeePerGas` gives the answer valve's pulse-reth nodes give. On
  369 it runs rpc.pulsechain.com's oracle (erigon-pulse) over the held blocks, the newest 20 or
  fewer. Per block it drops tips under 1,000 gwei, the coinbase's transactions and
  self-transfers, and keeps the lowest 40% of the rest (at least 3). It answers the 60th
  percentile of those samples, at most 1 PLS. With no sample it keeps its last answer, and
  50,000 gwei before its first. On 943 it is a fixed 1,000,000 wei (0.001 gwei), the network's
  minimum accepted tip. `eth_gasPrice` adds the head's base fee. The `eth_feeHistory` rewards
  on 369 are rpc.pulsechain.com's too: they skip the coinbase's transactions and
  self-transfers, with no tip floor, and read each percentile of the gas of the transactions
  left. A block with none left has zero rewards. On 943 the rewards are geth's.
* Request ids: a string, an integer of at most 64 bits, or null. As serde_json reads a number
  with a fraction, an exponent or more digits as a float, whose text it cannot echo, such an id
  gets `-32600` `invalid request` with a null id. geth echoes any number id as sent.
* Batches: at most 1000 requests, as geth. A larger batch gets an array of one `-32600`
  `batch too large` error with the id of its first call, as geth answers it.
* Responses: when a batch's answers pass 25,000,000 bytes, as geth, each later answer gets
  `-32003` `response too large`. A single answer over 64 MiB gets the same error, and so
  does an `eth_getLogs` whose logs hold more than 24 MiB of data and topics. Do not send it
  again unchanged: ask for less.
* Requests: a body over 5 MiB gets HTTP 413, as geth. Each body is charged its bytes and its
  parsed form to a shared 48 MiB body budget. One body may hold at most 12 MiB of it, so one
  request cannot hold the whole budget; a body charged more gets HTTP 413 `body too large`. A
  body of 5 MiB of hex data fits.
* Busy: when large responses in flight fill the 64 MiB shared response budget, an answer gets
  `-32005` `server busy: too many large responses in flight`. When large request bodies fill the
  body budget, a body that finds no room for its parsed form within 1 s gets `-32005`
  `server busy: too many large requests in flight`. When 256 receipt fetches run, or a wide
  receipt read (`eth_getLogs`, `eth_feeHistory` rewards) finds none of its 16 permits free
  within 1 s, the read gets `-32005` `server busy: too many receipt fetches in flight`. Send
  any of them again later.
* Log limits: an `eth_getLogs` that matches more than 10,000 logs gets `-32005` `query
  returned more than 10000 results`, as Infura answers it. One whose filter's bloom matches
  more than 32 blocks with transactions whose receipts the node does not hold gets `-32005`
  `query needs the receipts of more than 32 blocks the node does not hold: narrow the block
  range or the filter`. Ask for a smaller range. Blocks whose receipts the store holds do not count toward the
  32, so a range of stored blocks can span the window with no peer request. An `eth_getLogs` or fee history that would read more than
  64 MiB (encoded) of stored receipts in one request body gets `-32005` `query needs more than 64 MiB of stored receipts: narrow the
  block range or the filter`.
* Timeout: a request still unanswered after 60 s gets `-32002` `request timed out`, as geth. So
  does a large request body that sends nothing for 10 s or arrives slower than 256 KiB/s. A
  batch keeps the answers it finished before then.
* Readiness: a `GET` or `HEAD` of `/ready` on the RPC address answers HTTP 200 when the node
  is ready and 503 when it is not, with `{"ready": <bool>, "checks": [...]}`. Each check has
  an `id`, a `label`, `ok` and a `detail` that says why it fails. The checks are `consensus`
  (the node follows heads and is not halted), `head` (the head is fresh, by the stale-head
  rule of `--head.max-age`), `peers` (a connected peer serves `snap/1`, or an `--upstream.url` is given) and `state` (the
  node's own state probe verified a read at most 6 blocks below the head). After each new
  head the node reads the account of the head's beneficiary at the head, fetching what it
  misses in every `--state.on-miss` mode, within 20 s. A client's read never counts, so an
  odd key or block cannot take the node out of a load balancer. Any other `GET` is the empty
  health check below.
* Host check: a request whose `Host` header is not `localhost` or an IP literal gets HTTP 403
  `invalid host specified`, as geth's default `--http.vhosts`. The check stops DNS rebinding, and
  no flag turns it off. A reverse proxy must send a local `Host`. nginx `proxy_pass` does this by
  default. In Caddy, write:

  ```caddyfile
  reverse_proxy 127.0.0.1:8545 {
      header_up Host {upstream_hostport}
  }
  ```
* With `--head.verify=quorum` a finalized-anchor mismatch halts the node (`-32000`
  `not serving: finalized anchor mismatch`). When the head-confirm peer or a beacon quorum
  confirms the anchor block, the node re-seeds from it at once (see the trust model). Otherwise it
  stays halted until a later check agrees or an operator restarts it. With
  `--head.verify=sync-committee` a mismatch does not halt the node: see the trust model.
* With no confirmation source, a head below the finalized anchor halts the node (`-32000`
  `not serving: the head is behind the finalized anchor`, and `lite_anchor_ahead` is 1): nothing
  checks the head against the anchor. The node keeps following heads. It serves again when a
  later check agrees at or above the anchor's number. A head more than 512 blocks below cannot
  walk there, so only a restart clears it, and the node logs an error that says so.
* With `--head.verify=sync-committee`, a store older than the weak-subjectivity estimate does not
  serve (`-32000` `not serving: the light-client store is not yet confirmed by the finalized
  anchor`) until the anchor reports its finalized root. The node keeps following heads. See
  "Weak subjectivity and the anchor check" below.
* Other `-32000` refusals:
  * `no head yet: waiting for the consensus client`: no head has been followed since start.
  * `head is stale`: see `--head.max-age`.
  * `not serving state: the head is too far past the finalized block (finality stalled)`: the
    head ran more than 2048 blocks past the finalized block.
  * `finalized block not confirmed yet`: for the `safe` and `finalized` tags, until a beacon
    quorum confirms the finalized block at depth.
  * `not serving: the chain was re-seeded during the request`: the request ran across a re-seed;
    send it again.
  * `not available in lite node: outside the recent block window`: a state read or
    `eth_feeHistory` names a block above the head or a hash the node does not hold, or an
    `eth_getLogs` names a `blockHash` the node does not hold.
  * `maxFeePerBlobGas specified without blobVersionedHashes`: an `eth_call` or
    `eth_estimateGas` with a blob fee and no blob hashes, as geth answers it before any other
    check. `blob transaction missing blob hashes`: one with an empty `blobVersionedHashes`.
    geth wraps that text with the gas of the run (`err: ... (supplied gas N)`); the node does not.
  * `exceed max topics` and `exceed max addresses or topics per search position`: an
    `eth_getLogs` filter with more than 4 topic positions, or more than 1000 addresses or
    alternatives at one position, as geth answers them.
  * `not available in lite node: BLOCKHASH of a block outside the held headers`: an `eth_call`
    or `eth_estimateGas` read `BLOCKHASH` of a block below the held headers.
  * `block is not canonical`: a block given by hash with EIP-1898 `requireCanonical: true` is
    held but not on the followed chain.
  * `invalid transaction: <reason>`: the raw transaction does not decode.
  * `transaction type not supported`: a blob (EIP-4844) transaction, or on PulseChain a set-code
    (EIP-7702) transaction, which the chain does not schedule, as geth answers it. On Ethereum a
    blob transaction is refused too: peers take it only with its blobs, which the node does not
    relay.
  * `only replay-protected (EIP-155) transactions allowed over RPC`: a transaction that names
    no chain, as geth answers it by default.
  * `invalid chain id for signer: have N, want M`: a transaction signed for another chain.
  * `oversized data: transaction size N, limit 131072`: a transaction over geth's 128 KiB
    limit.
  * `nonce too low: address A, tx: N state: M` and `insufficient funds for gas * price + value:
    balance B, tx cost C, overshot O`: geth's texts, checked against the head's verified state.
    The cost is the gas limit times the fee cap (the gas price of a legacy transaction), plus
    the value.
  * `exceeds block gas limit`, `max priority fee per gas higher than max fee per gas`,
    `intrinsic gas too low: gas N, needed M` and `max initcode size exceeded: code size N,
    limit 49152`: geth's pool checks.
  * `no peers to send the transaction to`: no eth peer is connected. Send it again later.
  * `invalid reward percentile: <reason>`: an `eth_feeHistory` with more than 100 reward
    percentiles, one outside 0 to 100, or one not above the one before it, as geth answers it.
  * `transaction sender could not be recovered from its signature`: a held transaction has a
    signature that does not recover. The node never answers the zero address instead.
  * `state unavailable: <reason>`: in `fetch` mode, no peer served the state, or every answer
    failed verification. Send the request again later.
  * `receipts unavailable: <reason>`: no peer served the block's receipts, or every answer failed
    verification. Send the request again later.
  * `receipts do not match the block`: the held receipts and the block's transactions differ in
    count.
  * `round N missed the same state after it was fetched` and
    `state discovery did not converge after N rounds`: in `fetch` mode, the fetched state did not
    complete the read. Send the request again.
  * `execution aborted (timeout = 5s)`: an `eth_call` ran past `--rpc.evmtimeout`, as geth
    answers it, or an `eth_estimateGas` did (geth sets no such limit on an estimate). The text
    names the limit set, in Go's form (`500ms`, `1m30s`). The node stops the run at once, so the
    run holds no EVM thread past the limit. It also stops a run whose request has gone, for example at the 60 s request
    timeout.
  * `execution aborted` and `rendering failed: <reason>`: the node stopped the work before it
    finished, for example at shutdown.
  * An `eth_call` or `eth_estimateGas` that halts or that the EVM refuses answers the EVM's text.
* Metrics: `lite_requests_total{method,outcome}`, `lite_answers_total{verified}`,
  `lite_cache_bytes`, `lite_disk_bytes`, `lite_disk_limit_bytes`, `lite_head_lag_seconds`,
  `lite_receipt_sets`, `lite_receipt_bytes`, `lite_receipt_hits_total` (reads answered from disk),
  `lite_receipt_file_bytes` (the receipt database file, free pages included), `lite_receipt_fill_stored_total`
  (sets the fill stored), `lite_receipt_fill_full` (1 when the store is full and the fill has stopped),
  `lite_receipt_prefetch_failures_total` (a new head whose receipts were not fetched, or fetched but not stored),
  `lite_disk_bytes` counts the state store only, and `lite_disk_limit_bytes` is the whole `--disk.limit`:
  the state store takes three quarters of it and the receipt store one quarter.
  `lite_head_number`, `lite_peers{kind=static|discovered}`,
  `lite_proof_failures_total{source=beacon|anchor|peer|upstream}`,
  `lite_anchor_mismatch`, `lite_anchor_ahead`, `lite_anchor_unreachable_total`,
  `lite_silent_drops_total` (discovered peers refused as silent, one per peer and refusal: see
  Notes), `lite_warm_queue`,
  `lite_beacon_optimistic_total{source}`, `lite_head_verify{mode}`, `lite_unconfirmed_start` (1
  when nothing but the anchor confirms the block the node starts from: alert on it), and with
  `--head.verify=sync-committee` `lite_sync_committee_period`, `lite_sync_participation` (the
  signers of the last accepted update), `lite_sync_checked_participation` (the signers of the
  last update the node accepted or refused for too few signers, out of 512; a refused count is
  the source's claim, not signature-checked), `lite_sync_too_few_signers_total` (updates refused
  because fewer than 342 of the 512 members signed) and
  `lite_anchor_disagreements_total` (anchor checks that disagreed with the verified chain). A
  beacon block marked `execution_optimistic` is refused
  but counts as unavailable, not as a proof failure. `lite_answers_total{verified="true"}` counts
  answers checked against a block's roots; `verified="false"` counts `eth_blockNumber`,
  `eth_syncing`, `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory` and the hash
  that `eth_sendRawTransaction` answers, which no root checks. The node answers above count in neither series.
* Round metrics, by `method` (`eth_call`, `eth_estimateGas`, `eth_getBalance`,
  `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` and `eth_sendRawTransaction`, which
  reads the sender's account). A request reads state in runs: a run that misses state is thrown
  away, the node fetches what it missed, and the next run starts. `lite_rounds{method}` is a
  histogram of the runs of each request, answered, failed or dropped at its deadline, with `le`
  buckets 1, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30 and 40: 1 when the node held the state.
  `lite_rounds_fetched_keys_total{method}`
  counts the keys of state (an account, a slot or a code hash) the runs missed and the node fetched
  and stored, and the code of each account an `eth_call` or `eth_estimateGas` round fetched. One
  key can take several trie nodes, and a key that several requests wait for in one fetch counts
  once for each. `lite_rounds_exhausted_total{method}` counts the requests that
  still missed state after the round limit, 40 runs. The node's own state probe counts in none.
  In `error` and `error-and-warm` modes a request with misses makes one run and fetches nothing.

## Ethereum mainnet and Sepolia

The node follows Ethereum with the same code as PulseChain. These things differ:

* **Head.** Use `--head.verify=sync-committee`. Ethereum has many independent beacon providers, and
  the sync committee's signature decides the head, so one honest source is enough. The node knows
  each fork from Altair to Gloas.
* **Beacon sources.** A source must serve `/eth/v1/beacon/light_client/bootstrap/{root}`,
  `/updates`, `/finality_update` and `/optimistic_update`, and `/eth/v2/beacon/blocks/{id}`. From
  Gloas on it must also serve `/eth/v1/beacon/execution_payload_envelopes/{root}`.
  Lighthouse serves the light-client routes only with `--light-client-server`; Lodestar, Nimbus
  and Teku serve them by default. On 2026-12-04 these public sources answered them with no key:
  `https://ethereum-beacon-api.publicnode.com` and `https://lodestar-mainnet.chainsafe.io` on 1,
  `https://lodestar-sepolia.chainsafe.io` on 11155111. Checkpointz servers
  (`mainnet.checkpoint.sigp.io`, `sync-mainnet.beaconcha.in`) do not; they serve as the anchor.
* **Anchor.** The built-in anchor is a Checkpointz server: Sigma Prime's on 1, ethPandaOps' on
  11155111.
* **Checkpoint.** Mainnet ships a pin with its bootstrap, as 369 does. A checkpoint or saved
  store must be inside the chain's weak-subjectivity period (Electra spec): 14 days on mainnet
  (the period is about 15.7 days) and 1 day on Sepolia (about 1.2 days, with about 61k ETH
  staked). So each release refreshes the mainnet pin. Sepolia ships no pin. On Sepolia give
  `--checkpoint`: a finalized root that two independent sources agree on. With an expired pin, and
  with no `--checkpoint` and no saved store, sync-committee mode takes the anchor's finalized root
  only when sources off the anchor's host confirm it. The anchor gives the root alone. Each source
  off its host that answers must give a header that hashes to that root, marked finalized and
  canonical. One that gives another header, or calls the block not canonical, refuses the start.
  One that does not answer, or gives the right header but has not finalized it yet, is skipped. The root must be newer than the pin and inside the limit. The node logs which sources agreed, and counts the start in
  `lite_checkpoint_refresh_total`. With no such confirmation the node refuses to start, and the
  error says why.

  On Sepolia the 1-day limit decides what a restart does:
  * Down for less than a day: the node resumes from its saved store, as on any chain.
  * Down for more than a day, with `--checkpoint`: the node ignores the stale store with a
    warning and bootstraps at the given root. Give a root that is less than a day old.
  * Down for more than a day, without `--checkpoint`: the node ignores the stale store and
    bootstraps at the anchor's finalized root. The anchor alone then decides the first
    committee, and the node warns.

  A
  beacon source that serves the light-client bootstrap must be the second one, because
  `scripts/checkpoint-root.sh` takes the bootstrap from it:

  ```
  scripts/checkpoint-root.sh https://mainnet.checkpoint.sigp.io \
    https://ethereum-beacon-api.publicnode.com
  ```

  Without a pin or `--checkpoint`, the anchor's finalized root decides the first committee, and
  the node warns.
* **State.** Give an `--upstream.url` that answers `eth_getProof` at a recent block. The mode is then
  `only` by default. Ethereum peers serve little `snap/1` state: geth serves it for about the
  newest 128 blocks, and reth and most other clients serve none. So peers would miss most reads,
  and each miss waits for a peer timeout first. `--upstream.mode=fallback` still works. Without an
  upstream the node starts, warns, and reads only what peers serve. Receipts still come from
  `eth/68` peers through discovery. `https://eth.drpc.org` answered `eth_getProof` with no key on
  2026-12-04; `ethereum-rpc.publicnode.com` refuses it.
* **EVM.** The chain spec is reth's own (`MAINNET`, `SEPOLIA`), so calls run under every fork up to
  Osaka (CLZ, the new MODEXP and P256VERIFY costs) and its blob-parameter forks. `eth_call` and
  `eth_estimateGas` run a call with an `authorizationList` as an EIP-7702 transaction, as geth
  does: the EVM checks each authorization against the state and skips a bad one. A call with
  blobs is still refused.
* **Fees.** `eth_maxPriorityFeePerGas` runs geth's oracle over the held blocks: the 3 lowest tips
  of at least 2 wei in each of the last 20 blocks, one block more for each block that gives
  one tip or none (up to 40), the 60th percentile, at most 500 gwei. The first answer is 0.001
  gwei, geth's default miner tip.
* **Gloas.** Sepolia runs Gloas (ePBS, EIP-7732) from epoch 353024 (2026-10-06); mainnet schedules
  none yet. A Gloas beacon block carries no execution payload: its bid commits to the hash of the
  execution block it builds on, and the light-client header proves that hash. The payload comes in
  the envelope of the earlier beacon block whose bid named it. The node walks `parent_root` to that
  block (past empty slots, each of which must build on the same hash), reads its envelope, and
  rebuilds the Amsterdam header: the envelope's `parent_beacon_block_root`, the block access list
  hash (keccak of the list) and the slot number, and the builder requests (EIP-8282) in the
  requests hash. The header must hash to the bid's hash. Sepolia was checked live on 2026-12-04:
  block hash, state root, `eth_call` and `eth_getBalance` matched a public RPC
  (`https://sepolia.gateway.tenderly.co`, which answers `eth_getProof` with no key).

Mainnet:

```
reth-lite --chain=1 --datadir=/var/lib/reth-lite-1 --head.verify=sync-committee \
  --beacon.url=https://ethereum-beacon-api.publicnode.com \
  --beacon.url=https://lodestar-mainnet.chainsafe.io \
  --upstream.url-file=/etc/reth-lite/upstream-urls
```

Sepolia:

```
reth-lite --chain=11155111 --datadir=/var/lib/reth-lite-11155111 --head.verify=sync-committee \
  --beacon.url=https://lodestar-sepolia.chainsafe.io \
  --checkpoint=0x<finalized root> --upstream.url-file=/etc/reth-lite/upstream-urls
```

## Upstream state sources

With `--upstream.url` the node can fetch state from JSON-RPC endpoints, such as a node you run
or a provider. It asks with batched `eth_getProof` and `eth_getCode` calls, at most 20 in one
request with an `eth_blockNumber` first, and names the block by hash (EIP-1898). It verifies
every proof against that block's state root, and code against the code hash the verified
account names, as it verifies a peer's answer. So an upstream cannot make it give a wrong
answer, only fail to give one.

* An endpoint whose answer fails verification is not asked for 30 minutes while another
  endpoint is not resting, and what it was asked for goes to the next endpoint. When every
  endpoint rests, the node asks them all. The warning is logged once per rest. It counts in `lite_proof_failures_total{source="upstream"}`.
* An endpoint that fails 3 requests in a row (no connection, a timeout, an HTTP error) rests for
  30 s. A JSON-RPC error, a `null` result, or an `eth_blockNumber` below the block, sends the call
  to the next endpoint and rests no one.
* A request may take 8 s, and an answer may be 8 MiB; at most 4 requests run at once. An
  answer whose parsed form would take more than 16 MiB is refused before it is parsed.
* `eth_getCode` takes an account, so a code miss is asked of an account that the read found
  with that code hash, or one that an upstream proved.
* At start the node asks each endpoint for `eth_blockNumber` and logs whether it answers.
* With `fallback` and no `--peer` and discovery off, state comes from the upstreams only, and
  receipts, which come from peers, cannot be fetched.

## Trust model

The node verifies state, code, bodies and receipts against a block's roots. It cannot verify the
block itself: it learns the head from the beacon URLs. Here is what each source can and cannot do.

* **Beacon URLs** choose the head. The rebuilt block hash proves only that a payload is
  self-consistent. So `--beacon.quorum` sources that agree can forge the header fields of a
  block that carries the real state root: timestamp, base fee, prevrandao and transactions. A
  quorum of `1` means any one URL can do this. Only a quorum above half the URLs tolerates a
  hostile minority.
* **A static `--peer`** is a second check on the head. With `--head.confirm=peer` (the default
  with `--head.verify=quorum`) the node follows a new head only when a static peer reports the same block hash. A forged head
  then needs the beacon quorum and that peer to agree. Choose a peer you run or trust.
* **`--head.confirm=none`** drops that check: the beacon quorum alone decides the head. The start
  error for a missing `--peer` suggests this flag; use it only when you trust the beacons. With
  `--beacon.quorum 1` it also drops the check on the first seed: see the anchor below.
* **The finalized anchor** (`--finalized.url`) is checked at start, when finality moves and at
  least every `--finalized.recheck`. With `--head.verify=quorum` a held block that disagrees with
  it halts serving. After the first seed the anchor's word alone never changes the held chain. The
  node re-seeds from the anchor block only
  when the head-confirm peer (`--head.confirm=peer`) or a beacon quorum (`--beacon.quorum` of 2
  or more) confirms that block, the block is less than one hour old, and it is not below the held
  finalized block. A re-seed drops every held block above the anchor, so `lite_head_number` falls
  to the anchor's number, and it clears the halt. The node also re-seeds forward under the same
  conditions when the anchor block is above the held head. With no confirmation source, a head
  below the anchor halts serving. The node keeps following heads, and serves again once the
  anchor agrees at or above its number. The first seed at start needs the same confirmation when
  a confirmation source exists.
* **An unconfirmed start.** Two configurations have no confirmation source at start, both with
  `--head.confirm=none`:
  * `--head.verify=quorum` with `--beacon.quorum 1`.
  * `--head.verify=sync-committee` when the first store is a bootstrap at the anchor's finalized
    root: the chain has no pinned checkpoint (943 today), no `--checkpoint` is given, and the
    data directory holds no usable `sync-committee.ssz`. `--beacon.quorum` confirms nothing in
    this mode.

  The node still starts, but it seeds from the anchor block alone, when that block is less than
  one hour old. A wrong or hostile anchor then chooses the block the node starts from, and in
  sync-committee mode also the first committee. Every verified answer rests on that choice. The
  node makes this loud:
  * At start it logs `UNCONFIRMED START` at warn level, with the flags that remove the risk.
  * When it seeds it logs `UNCONFIRMED SEED` at warn level, with the block number and hash, and
    `trusting the anchor alone`. Check that hash against a source you trust.
  * `lite_unconfirmed_start` reads 1 for the life of the process, and 0 in every other
    configuration. Alert on it.

  In quorum mode, do one of these to remove the risk: give a second `--beacon.url` and
  `--beacon.quorum 2` or more; use `--head.confirm=peer` with a `--peer`; or use
  `--head.verify=sync-committee` on a chain with a pinned checkpoint or with `--checkpoint`. In
  sync-committee mode, give `--checkpoint` with a root you trust. `--head.confirm=peer` with a
  `--peer` also clears the warning: the peer confirms the first block and each head, but not the
  committee.
* **`--head.verify=sync-committee`** replaces the beacon quorum for heads and finality. The node
  checks the sync committee's BLS signature over each head (at least 2/3 of the 512 members) and
  proves the execution block hash into the signed beacon header. One hostile beacon URL can then
  delay the head, but it cannot forge one. Below 2/3 participation the node stops advancing, and
  `lite_sync_too_few_signers_total` and `lite_sync_checked_participation` show it. The trust root
  is the first committee. On the first start it comes from a light-client bootstrap at a trusted
  checkpoint root: `--checkpoint`, or else the root pinned for the chain in the binary (369 has
  one; see "Refreshing the checkpoint pin"). The bootstrap at a pin ships in the binary, so no
  source must serve it. A
  `--checkpoint` root needs a beacon source that serves `light_client/bootstrap` at that root.
  lighthouse-pulse builds a bootstrap from the block's state, and a node without
  `--reconstruct-historic-states` deletes that state about one epoch after the block is
  finalized. So give a root that is the source's current finalized root. The node then catches
  up with signed `light_client/updates` and seeds at the latest
  finalized block they prove; it does not ask the anchor for a root, a bootstrap or a seed. The
  node refuses a checkpoint whose block is more than 30 days old. A chain with no pin and no
  `--checkpoint` (943 today) bootstraps at the anchor's finalized block root, and the node warns
  that the anchor's root alone then decides the first committee. The seed checks compare only
  the execution block under that root, not the beacon state that holds the committee. So the
  peer confirmation of the seed does not cover the committee, and `--head.confirm=peer` protects
  heads only. Choose an anchor you trust for that first start. Later committees follow from
  signed rotations. A restart with a usable `<datadir>/sync-committee.ssz` resumes from the
  saved store, and the file wins over the checkpoint. Delete the file to bootstrap again. After the seed, verified finality
  always wins over the anchor. An anchor that disagrees with the verified chain does not halt
  serving: the node logs a warning once per disagreement, with the anchor's host label, counts
  each such check in `lite_anchor_disagreements_total`, and keeps serving. It re-seeds from the
  anchor block only when the head-confirm peer or a finalized block that the committee signed
  confirms it, and never below a block the committee finalized. In this mode the node refuses
  `--beacon.quorum` above `1`, and the beacons confirm no anchor block. Extra beacon URLs give
  liveness: the node uses the first update that verifies. In this mode `--head.confirm` defaults to `none`, so no `--peer` is needed. The
  committee members are not slashed for signing a wrong header, so an explicit
  `--head.confirm=peer` keeps its value as an extra check.
* **Upstream state sources** (`--upstream.url`) cannot make the node give a wrong answer
  either: every proof and code blob is checked against the head's roots. An upstream sees which
  accounts and slots the node reads, and the URL may hold a key: use one you run or trust.
* **Discovered and static peers** that serve state cannot make the node give a wrong answer: every
  piece is checked against the head's state root. A peer whose data fails verification is dropped
  and ignored for 30 minutes. A built-in peer serves state only: it never confirms a head, and a
  silent discovered peer is refused for 6 hours (see Notes).

### Weak subjectivity and the anchor check

A light client is safe only from a root inside the network's weak-subjectivity period. Past it,
validators that have exited could sign another chain without being slashed. The node keeps an
estimate of the period for each network (`ws_estimate` in
`crates/pulsechain/light-client/src/checkpoint.rs`): 14 days on mainnet, 1 day on Sepolia and 3
days on PulseChain.

PulseChain keeps its 30-day pin limit, so a release's pin stays usable for a month. The 3-day
estimate comes from the phase0 formula, because PulseChain runs Capella. 369's finalized state
on 2026-12-04 had 46,540 active validators at about 32M PLS each, which gives 833 epochs of 320
s (3.1 days). The anchor check covers the gap between the 3-day estimate and the 30-day limit:

* **At a start** from a root older than the estimate (the pin, `--checkpoint` or the saved
  store), the node follows heads and catches up, but it does not serve. Each anchor check
  compares the anchor's finalized root with the store's and logs one line while they differ.
  Once the anchor confirms the store, the node serves. A start at the anchor's own root needs no
  check.
* **While running**, the node stops serving under the same rule when the store's finalized block
  and the last anchor confirmation are both older than the estimate.
* **A finality move or a new sync committee over a root older than the estimate** stops serving
  at once, and only the anchor lifts the hold. An old committee can sign such an update, so
  the update's own new root never lifts it. Neither does an anchor still at the old root or
  an earlier one: the anchor must name a root newer than the old one. This also covers a store
  a little younger than the estimate at start, followed by a long gap.

The anchor confirms the store when its finalized root is the store's finalized root or one of
the last 8 finalized roots that verified updates proved. So an anchor one epoch behind still
confirms, within the limit above.

A matching root is not enough to lift a hold. Updates taken while the store was not confirmed
can carry an old committee's own keys as the next committee, over real finalized headers. So
before it serves again, the node fetches `light_client/bootstrap` at the confirmed root from a
beacon source, checks it against that root, and replaces its store with it. The committees then
come from the bootstrap, and the next committee is learned again from new updates. The node then
seeds its chain again at the block under that root. This drops the blocks, head and finality
it took while held. If no source serves the bootstrap or that block, the node stays held, logs one line, and tries again at the next check.
While the hold is latched the node does not write the store file, so a restart does not load
the latched store.

One gap remains. During an honest finality stall longer than the estimate, the anchor confirms
the stalled root, and the node serves from it. Someone with the keys of a committee from inside
the stall can then sign heads that the node takes, until the stall ends. This needs both a stall
longer than the estimate and committee keys from inside it. At start the node warns when a beacon source has the anchor's host (the last two
labels of the name, as in the trust label). One operator then serves both, and the anchor check
is not independent.

While it waits, RPC calls and `/ready` answer `not serving: the light-client store is not yet
confirmed by the finalized anchor`. On Ethereum the estimate equals the age limit, so a start
never needs the check there, but a long gap in finality does.

## Refreshing the checkpoint pin

Each release refreshes the checkpoint pins in `crates/pulsechain/hardforks/src/network.rs`. A
pin more than 30 days old does not stop a new `--head.verify=sync-committee` node by itself: the
start takes the anchor's finalized root when a second beacon source confirms it, as described under
"Checkpoint" above. Without that confirmation the node refuses to start. So refresh the pin with
each release. A node whose store file is for this
chain and at most 30 days old resumes from the file and is not affected. A node with an older or
damaged file bootstraps at the pin, as a new node does.

1. Run `crates/pulsechain/lite/scripts/checkpoint-root.sh -o
   crates/pulsechain/light-client/checkpoints/<chain>.json <beacon-url> <check-url>` for each chain with
   two independent sources. `<beacon-url>` must serve the finalized state (Checkpointz does).
   `<check-url>` must serve `/eth/v1/beacon/headers/{root}` (a beacon node does, such as
   a synced Lighthouse-Pulse node; for 369 `https://pulsechain-beacon-api.publicnode.com` does,
   and `https://rpc-pulsechain.g4mm4.io/beacon-api` did not answer on 2026-12-07). Each `-` reads one URL from a line of stdin,
   which keeps a key out of `ps`. The script never prints a URL. It reads the finalized root, its
   block and the finalized state (about 19 MB of SSZ). It hashes the state, the block body and the
   header, and checks that they give the block's state root, the state's body root and the
   finalized root. It then checks that the second source has the same genesis and calls the root
   finalized and canonical, with the same header. A pin is the trust root of every new node, so
   with `-o` the second source is required. Then it writes the bootstrap at the root and prints
   the table entry and the header fields. Needs `curl`, `jq` and `python3`.
2. Replace the chain's `checkpoint` entry and its comment, with the date and both sources. A new chain's bootstrap
   file also goes into `SHIPPED_BOOTSTRAPS` in `src/light_client.rs`.
3. For 369, replace the header fields in the `the_369_checkpoint_is_the_root_of_its_header` test
   and the slot in the `--checkpoint` row of the flags table above.
4. Run `cargo test -p reth-pulsechain-forks -p reth-pulsechain-lite`.

An operator can do step 1 too, and pass the root as `--checkpoint`. A source must then serve
`light_client/bootstrap` at that root when the node starts, so start the node within a few
minutes, while the root is still the source's finalized root.

## Remembered peers

With discovery on, the node keeps the peers that answered a fetch with data that verified against the head. It writes them to `<datadir>/known-peers.txt`, one `enode://... <Unix seconds>` line each: the 16 most recent, most recent first. The next start dials them at once, beside discovery. A `--peer` node that proves state is kept too. The file is checked every 5 s and written only when it changed.

* Proof: a verified answer to a state or receipts fetch. The snap/1 probe does not count. An empty probe answer shows only that the peer speaks snap/1.
* Trust: a remembered peer is not trusted. It meets the same admission and verification as a discovered peer, and no trust rule, peer limit or admission check changes for it. At start the node dials at most `--max-peers` of them, so a remembered peer never takes a static peer's slot.
* Refusal: go-pulse refuses a second inbound connection from one address within 30 s. A remembered peer is dialed again 35 s after start, so a dial that a quick restart loses is tried once more. A refusal does not forget a peer.
* Forgetting: a peer that has not answered with verified data for 3 days is dropped from the file.
* `--discovery=off`: the node dials only the `--peer` nodes, as that flag says. It neither reads nor writes the file, so nothing is remembered in that mode.
* The file is untrusted input. It is read up to 8 KiB, bad lines and stale entries are ignored, and a missing or unreadable file gives no peers. A failed write logs a warning and does not stop the node.

## Notes

* With `--head.verify=quorum` the default `--head.confirm=peer` refuses to start without a
  `--peer`; with `--head.verify=sync-committee` the default is `none`. Without `--peer` (and
  with `--head.confirm=none`) discovery is on and the node finds its own state peers. A
  discovered peer is kept only if it negotiated eth/68, advertises snap/1 and has this chain's
  genesis and a matching fork id. With `--peer` discovery is off unless `--discovery=on`, and only
  the listed peers and the built-in ones are used. A built-in peer serves state only.
* A discovered peer that times out or gives no answer 6 times in a row, and never gives a good
  answer, is silent. Its session ends at once, and the node refuses it for 6 hours: the refusal
  bans it again each time the audit of connected peers sees it, and each such ban is not a new
  drop. Empty answers (busy, or an unknown root) never make a peer silent, so a peer that is
  behind or loaded is not refused. The 6th failure counts only after the first 5-failure bench
  has ended. Each drop counts once in `lite_silent_drops_total`. A peer the peers file remembers
  as good, and a static `--peer`, are never silent.
* Many PulseChain peers advertise snap/1 and never answer a snap/1 request. So the node's first
  request to a new peer is a probe: `GetByteCodes` for a hash that no account has. An honest
  server answers it at once with an empty list. A discovered peer that answers neither the probe
  nor any other request within `--snap.probe-timeout` (3 s by default) loses its session, and
  discovery fills its slot. A static `--peer` is kept, and the node logs a warning that names
  it.
* With `--beacon.quorum` above 1, every beacon URL must be on its own host. The check treats
  every loopback name and address as one host and ignores a trailing dot, but it cannot see two
  DNS names for one provider.
* With `--discovery=off`, no `--peer` and no built-in peer, the node cannot fetch state, unless
  it has an `--upstream.url`: reads outside held state miss.
* Receipts of new heads are kept on disk. After each verified head with transactions, the node asks a peer
  for that block's receipts in the background, one fetch at a time. Before each fetch it waits up to 2 s for
  client receipt fetches to end, then fetches anyway. A head that arrives during a fetch is skipped, so a slow
  peer leaves gaps in the store. A set is stored only when it hashes to the header's receipts root, under the
  block hash, in a database under `<datadir>/receipts`. A read checks the memory cache, then this store, and
  checks the root again, so a stored block needs no peer. The store keeps the newest 512 sets (the header
  window).
* The store fills itself. After the new heads, the node fetches the newest held block that it has no set for,
  and so on down the held window, one fetch at a time, with the same client-read wait as the head. A fill set
  never evicts a newer one. A block whose set does not fit the room left is remembered with its size and is
  not fetched again until the store has room for that size; a set over the live share is never fetched again
  while the slice is the same. A block whose fetch gives no set waits 5 s, then doubles that wait up to 5 min
  before it is fetched again. The fill moves on to older blocks meanwhile, so no refused block holds back the
  others. The memory keeps the 64 newest refusals. While nothing can be filled, the node scans again only when
  the store, the head, or a retry changes. A restart skips the blocks already stored.
  `lite_receipt_fill_stored_total` counts the sets the fill stored, `lite_receipt_fill_full` reads 1 while the
  store is full, and `lite_receipt_fill_refused` counts the blocks the fill is holding back.
* Memory of the receipt store: its database is memory-mapped, at the size of its slice, and its pages
  are file-backed and clean, so they count toward the process's resident size only as they are read or
  written. A live run after 10 minutes (`vmmap`, release build, 391 sets, 33 MB encoded, a 65 MiB file) had
  6.3 MB of the mapping resident and no dirty pages in it; the process's dirty memory was about 6 MB, and its
  physical footprint 46 MB, most of it compressed heap. Under a cgroup memory limit these mapped pages count
  against the limit as page cache charged to the cgroup. The kernel can reclaim them under pressure, but they
  still count as usage while resident.
* Disk limits for the receipt store: its database file is at most a quarter of `--disk.limit`, because the
  file's map is that size and a put that finds it full is refused. Its sets stay within half of that quarter
  in encoded bytes, and the lowest block number goes first. The other half is room for pages the database
  frees: a steady sync lets it reuse them. `lite_receipt_file_bytes` reports the file, and
  `lite_receipt_bytes` the encoded sets. A database that the storage library finds damaged is deleted and
  started empty.
* Stored receipts in a read: at most 4 stored sets decode at once for the wide reads (`eth_getLogs`, fee
  history) across all requests, and at most 2 for single-block reads, which have their own permits so a scan
  cannot queue them. Concurrent reads of one block share one decode. An `eth_getLogs` or fee history reads at
  most 64 MiB (encoded) of stored sets per request body; a batch shares that budget among its items. Past it
  the request fails with `-32005` `query needs more than 64 MiB of stored receipts: narrow the block range or
  the filter`. Sets already in the memory cache are not charged. A reorged-out block is never served: reads
  start from held blocks, by hash.
* Receipts come from a peer (eth/68 `GetReceipts`) and are checked against the header's receipts
  root; they are fetched in `fetch` mode and are a miss in the other modes. The node keeps the
  receipts of at most 64 blocks and 32 MiB, in RAM outside `--cache.size`, in two halves: 32
  blocks and 16 MiB for single reads (a receipt, a block's receipts), and 32 blocks and 16 MiB
  for wide reads (`eth_getLogs`, `eth_feeHistory` rewards). A wide read pushes out only wide
  sets.
* The node keeps each RPC answer as its JSON text from the moment it computes it until the client
  has read it. So the 64 MiB response budget bounds the memory that answers hold. A render of a
  full block, of block receipts or of a receipt with more than 256 logs also holds the typed
  answer and its parsed form until it ends. The parsed form of a block of small logs is about
  2.5 times its text. At most two renders run at once.
* With `--state.hot-set=N` the node counts the reads of up to 8N accounts and slots in RAM
  outside `--cache.size`: up to about 70 MB at the maximum, `65536`.
* The node seeds its chain from one finalized block. After each seed (at start and after a
  re-seed) it asks its peers for the 256 canonical blocks below the lowest block it holds, with
  eth/68 `GetBlockHeaders` and `GetBlockBodies`, the `--peer` nodes first. It keeps a header
  only when its hash is the parent hash of the block above it, so the run links to the seeded
  block, and a body only when it matches its header's roots. So `BLOCKHASH` and reads of
  recent blocks work right after a start. A block whose body no peer serves is held for
  `BLOCKHASH` only. The backfill stays inside the 512-block header window below the head, and
  its bodies count in the body budget below, the lowest first. It tries three times, 5 s
  apart. A backfill that did not hold the 256 blocks with their bodies (no peer answered, or a
  body did not match) is tried again after 30 s, then after twice as long each time, at most
  10 minutes, until it finishes or the node re-seeds.
* The node keeps the bodies of held blocks in RAM outside `--cache.size`: 10% of memory, at least
  32 MiB and at most 256 MiB (256 MiB when memory is not found), by the node's estimate of their
  size, and up to as much again while the node walks to a new head. Past that, the oldest blocks
  lose their bodies: they still count for the chain, but they are not served. The head and the
  finalized block always keep theirs.
* At start the node logs the memory it found, where it found it, the cache size and the body
  budget. A `--cache.size` that does not fit stops the start with an error that names the size,
  what the node needs and the memory found, for example: `--cache.size=1GB (a heap of up to
  1229MB) and the node's fixed budgets need 1722MB, but the box has 1024MB (cgroup memory limit)`.
