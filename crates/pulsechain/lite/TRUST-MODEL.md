# reth-lite: trust model and modes

This page tells you what reth-lite proves, what it takes on trust, and from whom. Use it to pick
a mode and to judge what a hostile source can do to your answers. The flags themselves are in the
[README](README.md#flags). The sync-committee design is in
[SYNC-COMMITTEE-DESIGN.md](SYNC-COMMITTEE-DESIGN.md).

A reference such as `src/config.rs:1040` is a line in this crate at release candidate
`v2.11.0.15-pulse`. A reference that starts with `../light-client/` is in the
`reth-pulsechain-light-client` crate.

## The short version

reth-lite proves every answer against the roots of one block: the head. It checks state, code,
block bodies and receipts against that block's header. It runs `eth_call` and `eth_estimateGas`
itself, over that proven state. The open question is always the head. How much you can trust the
head depends on the mode:

* **Quorum mode** (the default) trusts a majority of your beacon URLs, and by default one static
  `--peer` must agree. No signature is checked.
* **Sync-committee mode** checks a BLS signature of two thirds of the PulseChain sync committee
  over each head. It trusts one checkpoint root, and nothing after it.

A state source (a snap peer or an `--upstream.url`) can never make reth-lite give a wrong answer
for an honest head. It can only refuse to answer, or answer slowly.

## Terms

| Term | Meaning |
|---|---|
| head | the execution block that latest reads use. All proofs are checked against its roots. |
| beacon source | one `--beacon.url`. It reports heads and serves beacon blocks. |
| beacon quorum | the number of beacon sources that must report the same head root (`--beacon.quorum`). |
| static peer | one `--peer`: an execution node that serves `snap/1` and can confirm heads. |
| discovered peer | a peer that discv4 or DNS discovery found. It serves state, never confirms a head. A remembered peer (README, "Remembered peers") is a discovered peer dialed again at the next start. |
| built-in peer | an enode from the chain's built-in list (`--built-in-peers`, empty today). It serves state only: it never confirms a head, so `--head.confirm=peer` still needs an operator-named `--peer`. |
| upstream | one `--upstream.url`: a JSON-RPC node that serves `eth_getProof` and `eth_getCode`. |
| anchor | the `--finalized.url` source. It gives the first block, and the node checks it again later. |
| checkpoint | a trusted finalized beacon block root. It gives the first sync committee. |
| seed | the first held block. All later heads must link to it by parent hash. |

## Modes

reth-lite has two head modes and several state-source configurations. You choose them
separately.

### Head modes

The head mode is `--head.verify` with `--head.confirm` (`src/config.rs:1035`).

| Mode | Flags | Needs | When to pick it |
|---|---|---|---|
| Quorum, peer-confirmed | `--head.verify=quorum` (default), `--head.confirm=peer` (default in this mode) | one or more `--beacon.url`, one or more `--peer`, an anchor | You run or trust one execution node, and you have no light-client beacon server. This is the default. |
| Quorum, beacons alone | `--head.verify=quorum --head.confirm=none` | three or more independent `--beacon.url` for a useful majority, an anchor | You trust your beacon providers as a group and have no peer to confirm heads. |
| Sync committee | `--head.verify=sync-committee` (`--head.confirm` defaults to `none` here) | one or more `--beacon.url` that run lighthouse-pulse with `--light-client-server` and serve `light_client/updates`; a checkpoint (pinned on 369) | You want each head signed by the chain itself. This is the strongest mode. |
| Sync committee, peer-confirmed | `--head.verify=sync-committee --head.confirm=peer` | as above, plus one or more `--peer` | You want the signature and an independent execution node to agree on each head. |

The node refuses `--head.confirm=peer` without a `--peer` (`src/config.rs:1108`). It refuses
`--checkpoint` in quorum mode (`src/config.rs:1050`). It refuses `--beacon.quorum` above 1 in
sync-committee mode (`src/config.rs:1047`).

### State sources

The state source configuration decides where proofs come from. It does not change what is
proven.

| Configuration | Flags | State from | Receipts from |
|---|---|---|---|
| Static peers | `--peer` (discovery off by default) | the static peers | the static peers |
| Discovery | no `--peer` (discovery on by default), or `--discovery=on` | discovered peers, and static peers if given | the same peers |
| Upstream fallback | `--upstream.url` (mode `fallback` is the default) | peers first, upstreams when no peer serves the state | peers only |
| Upstream only | `--upstream.url --upstream.mode=only` | upstreams only | peers only |
| No state source | `--discovery=off` and no `--peer` and no upstream | nothing: reads outside held state miss | nothing |

Discovery runs discv4 and DNS discovery from the PulseChain boot nodes
(`src/config.rs:1189`). When the host's DNS resolver config cannot be read, the node turns DNS
discovery off and logs a warning. discv4 still runs (`src/net/wire.rs:974`).

### Miss modes

`--state.on-miss` decides what a read does when the state it needs is not held. It changes
failure behaviour, not trust.

| Value | A read of state that is not held |
|---|---|
| `fetch` (default) | fetches the state, verifies it, then answers |
| `error-and-warm` | answers `-32046` `state not verified locally` and fetches in the background |
| `error` | answers `-32046` and fetches nothing |

### Served namespaces

`--http.api` selects the namespaces the RPC port serves: `all`, `none`, or a list of `eth`,
`net` and `web3`. The default is `eth,net,web3` (`src/config.rs:150`). A method of a namespace
you leave out answers `-32601` `method not served` (`src/rpc.rs:744`). The flag does not change
trust. The RPC port binds loopback only (`src/config.rs:171`).

## What reth-lite always verifies

These checks run in every mode. They tie every answer to the head's header.

| Data | Check | Code |
|---|---|---|
| Beacon block from any source | The node rebuilds the execution header from the payload. Its keccak hash must equal the payload's `block_hash`. The transactions and withdrawals roots come from the lists in the payload. | `src/payload.rs:184`, `src/payload.rs:276` |
| Ancestors of a head | Each block must hash to its child's `parent_hash`. The walk stops at a held block, at most 512 blocks down (`src/beacon.rs:64`). | `src/beacon.rs:2995` |
| Backfilled blocks below the seed | Each header must be the parent of the block above it. Each body must match its header's roots. | `src/backfill.rs:83`, `src/backfill.rs:103` |
| Accounts and storage | Merkle proof against the block's state root. | `src/verify.rs:308`, `src/verify.rs:279` |
| Code | keccak of the code must equal the proven account's code hash. | `src/verify.rs:356` |
| Block bodies | transactions root, ommers hash and withdrawals root. | `src/verify.rs:384` |
| Receipts and logs | receipts root of the block's header. | `src/verify.rs:403` |
| `eth_call`, `eth_estimateGas` | The node runs the EVM itself over proven state. It uses an answer only from a run that missed no state. | `src/exec.rs:1` |
| A beacon block marked `execution_optimistic` | refused | `src/payload.rs` (`PayloadError::Optimistic`) |

So each answer is exactly as good as the head. The rest of this page is about the head.

## Trust model: quorum mode

### How a head is chosen

Each beacon source reports its head root. The coordinator moves the head when `--beacon.quorum`
sources report the same root (`src/beacon.rs:2459`). The default quorum is a majority: more than
half of the URLs (`src/config.rs:1040`). One URL gives a quorum of 1, two give 2, three give 2,
and four give 3. You can set a lower quorum; the node then warns that it is not a majority
(`src/config.rs:1134`). With a quorum above 1, every beacon URL must be on its own host
(`src/config.rs:1064`). The check sees loopback aliases and a trailing dot. It cannot see two DNS
names for one provider.

With `--head.confirm=peer`, a static peer must also hold the head's block hash as its canonical
block at that number. A static peer that holds a different block vetoes the head. Any one veto
wins (`src/beacon.rs:890`). This fails closed on purpose: a bad static peer can stall the
node, but it cannot make the node follow a wrong head. A peer that does not answer leaves the head unconfirmed, and the node
asks again.

### Per-source chain check

At start the node reads `/eth/v1/beacon/genesis` from each source. It compares
`genesis_validators_root` and `genesis_time` with the values pinned for the chain
(`src/light_client.rs:341`). A source on another chain stops the start
(`src/light_client.rs:361`). A source that does not answer is used, and the node checks it again
in the background, from one `--beacon.poll` up to five minutes apart. If it later proves to be on
another chain, the node withdraws its head reports from the quorum (`src/beacon.rs:1852`).

This check proves which chain a source serves. It does not prove that the source is honest. Until
an unread source is checked, its reports count toward the quorum.

### Finality

In quorum mode the `safe` and `finalized` tags move only when three things agree
(`src/beacon.rs:2343`):

1. the anchor's finalized block is held and canonical,
2. the head is at least 64 blocks above it (`src/beacon.rs:953`), and
3. `--beacon.quorum` beacon sources report it, or a held canonical block above it, as finalized.

Until then those tags answer `finalized block not confirmed yet` (`src/rpc.rs:903`).

### What a hostile source can and cannot do

The rebuilt block hash proves only that a payload is self-consistent. It does not prove that the
chain produced the block. So the beacon quorum, if it colludes, chooses every header field:
timestamp, base fee, prevrandao, coinbase, transactions, receipts root, logs bloom and the state
root.

| Attacker | Can | Cannot |
|---|---|---|
| A minority of beacon sources (below the quorum) | delay the head when the honest sources alone are fewer than the quorum; send bad blocks, which the node counts and moves back in the source order | choose the head |
| A quorum of beacon sources, `--head.confirm=none` | choose any self-consistent head and its ancestors; set the header fields above, so `eth_call` runs with a false block context; hide logs with a false bloom; hold the head still (the node then answers `head is stale`) | change state under a real state root: proofs still check |
| A quorum of beacon sources, with a static peer | hold the head still or delay it | move the head to a block the static peer does not hold as canonical |
| A quorum of beacon sources plus a state source it controls | serve made-up state that proves against a made-up state root, when the static peer does not confirm heads | do this with `--head.confirm=peer` and an honest static peer |
| One static peer | veto every head (the head goes stale); confirm a head only if the beacon quorum also reports it | move the head alone |
| The anchor | see [The anchor](#the-anchor) | |

Equivocation: two sources can report different roots. Only a root with quorum moves the head. With
quorum 1, any one source can move the head, so equivocation then decides which fork you follow.

## Trust model: sync-committee mode

### How a head is chosen

Each beacon source streams or serves light-client updates. The `LightClientStore` checks each
update before the source may report its root (`src/beacon/sync.rs:559`):

* At least two thirds of the 512 members signed: `participants * 3 >= size * 2`, so 342 or more
  (`../light-client/src/sync_committee.rs:963`). The node uses this one bar for optimistic heads
  and for finality.
* The BLS aggregate signature verifies against the committee the store holds, over the attested
  beacon header, with the domain of the pinned fork version and `genesis_validators_root`
  (`../light-client/src/sync_committee.rs:1138`).
* The slots are in order, and the signature slot is not ahead of the wall clock by more than
  500 ms (`src/beacon/sync.rs:42`).
* Merkle branches prove the execution payload header into the beacon body, the finalized header
  into the attested state, and any next committee into the attested state.

One verified update is enough. The quorum is 1 and has no job (`src/config.rs:1043`). Extra
sources give liveness: the node uses the first update that verifies. The node then fetches the
beacon block under the verified root. It takes the block only if its execution `block_hash` and
beacon `parent_root` equal the signed values (`src/beacon/sync.rs:684`). A source that serves
another block under a signed root is counted as a failure.

A verified finality update moves `safe` and `finalized` on its own, with no beacon quorum and no
64-block depth (`src/beacon/sync.rs:664`).

At start each source must match the pinned genesis and fork schedule. A source that differs is
dropped. A source that does not answer is kept but unused until it matches
(`src/light_client.rs:404`).

### The root of trust: the checkpoint

The first committee comes from a light-client bootstrap at a trusted root. The node picks the
first of these that it has (`src/config.rs:1050`):

1. a usable `<datadir>/sync-committee.ssz`, saved by an earlier run;
2. `--checkpoint=<root>`;
3. the root pinned in the binary for the chain. Chain 369 has one; chain 943 has none;
4. the anchor's finalized root. The node warns that the anchor alone then chooses the first
   committee.

A pinned bootstrap ships in the binary, so no source must serve it. The node refuses a checkpoint
or a saved store whose block is more than 30 days old
(`../light-client/src/checkpoint.rs:26`). This is your weak-subjectivity bound. After the
bootstrap, each later committee comes from a signed rotation.

Whoever gives you the checkpoint root can give you a made-up committee. A bootstrap at a root
proves only that its header hashes to that root. Treat a `--checkpoint` root as you treat a
private key: get it from a source you trust, and check it against a second one. The release
script for the pin checks two independent sources (see the README, "Refreshing the checkpoint
pin").

A pin older than the limit is not used as it is. With no `--checkpoint` and no saved store, a
sync-committee start replaces it with the anchor's finalized root, and only when sources off the
anchor's host confirm that root. The anchor gives the root alone; real Checkpointz anchors answer
404 on `headers`. Each source off the anchor's host that matches the pinned genesis and fork
schedule is asked for the root's header. A source that does not answer is skipped. A source that
has the root's canonical header but has not finalized it yet lags behind the anchor, and is skipped
too. A source that answers with a header that does not hash to the root, or that marks the root
not canonical, refuses the start, even when another source confirms. At least one source must
confirm. The root must be newer than the pin, inside the limit, and under 60 minutes old (a store
seeds only from a recent bootstrap block), and the bootstrap at it must prove it. Otherwise the
start is refused, and the error says why. The trust is weaker than a release pin's: a fake root gets
through only when the anchor and every source off its host that answers give it, with no person
reviewing the root.

On a pinned chain (369 and Ethereum mainnet) the anchor alone never chooses a new bootstrap root,
at start or later. The start takes the anchor's root only with the off-host confirmation above. A
re-bootstrap, which runs when the bootstrap block is too old to seed, repeats that confirmation
whatever the store's origin: `Bootstrap`, `Saved`, `Checkpoint` or a refresh. The weak-subjectivity
check is different: it adopts the anchor's finalized root only when the verified committee already
proved that root (`confirmable`), so it never picks a new root. With no confirming source, a
re-bootstrap keeps the old store and does not seed. Its outcome decides the retry:

* A disagreeing source, a pin that does not match, or a root that is not fresh enough refuses that
  root. The node remembers the refusal while the anchor still gives that root, so the sources are
  not asked again until the anchor's root moves.
* A silent or lagging source, an unreadable pin, or a bootstrap fetch error is transient. Nothing is
  remembered, and the next backoff pass asks again.

The seed loop retries with a backoff from 0.5 s to 30 s. Until a root is confirmed, reads that need
a head answer `no head yet: waiting for the consensus client`, and the weak-subjectivity check
answers `not serving`, with the reason. A chain with no pin (943, Sepolia) keeps the anchor's root
alone, as before.

### What a hostile source can and cannot do

| Attacker | Can | Cannot |
|---|---|---|
| Any number of beacon sources, after the checkpoint | withhold updates or blocks, so the head goes stale; send bad updates, which the node drops and counts | make the node follow a head that the committee did not sign |
| All beacon sources, at a period boundary | withhold `light_client/updates`, so the node never learns the next committee and stops at the period end (about 23 hours) | supply a made-up next committee: its branch must prove into a signed state root |
| Two thirds of the sync committee | sign a header that the chain did not produce. Sync-committee members are not slashed for this. | be caught without an independent check. `--head.confirm=peer` adds one. |
| The source of the checkpoint root | choose the first committee, so every later head | change a saved store file |
| The anchor, when it gives the bootstrap root (no pin, no `--checkpoint`, no store) | choose the first committee | |
| A static peer, with `--head.confirm=peer` | veto every head | move the head alone |

The committee signs what its members' clients validated. Nothing in reth-lite proves that the
block's execution was valid.

## The anchor

The anchor (`--finalized.url`) is one source, a third party by default on 369. On 943 you must
give one (`src/config.rs:1124`).

* **The first seed.** The node fetches the anchor's finalized block. The block must be less than
  one hour old (`src/beacon.rs:67`). When a confirmation source exists, it must confirm the block:
  the head-confirm peer holds it as canonical with blocks on top, or a beacon quorum of 2 or more
  reports it as finalized (`src/beacon.rs:2211`). In sync-committee mode the block must also carry
  the `block_hash` that the bootstrap proves, and the beacon quorum confirms nothing
  (`src/beacon.rs:1717`, `src/beacon.rs:2062`).
* **Later checks.** The node checks the anchor at start, when finality moves, and at least every
  `--finalized.recheck` (`src/beacon.rs:2239`).
  * In quorum mode, an anchor that disagrees with the held chain halts serving at once
    (`src/beacon.rs:2264`). The node re-seeds from the anchor block only when another source
    confirms it, the block is recent, and it is not below the held finalized block. With no
    confirmation source it stays halted until the anchor agrees again or you restart it.
  * In sync-committee mode, verified finality wins. An anchor that disagrees is logged once and
    counted in `lite_anchor_disagreements_total`. The node keeps serving
    (`src/beacon.rs:2388`).
* The node warns when the anchor is on the same host as a beacon URL: it is then no independent
  check (`src/config.rs:1164`).

### Unconfirmed start

Two configurations have nothing but the anchor to confirm the first block
(`src/config.rs:926`):

* quorum mode with `--beacon.quorum` of 1 and `--head.confirm=none`;
* sync-committee mode with `--head.confirm=none`, when the store is a bootstrap at the anchor's
  root (no pin, no `--checkpoint`, no saved store; 943 today).

The node still starts. It logs `UNCONFIRMED START`, then `UNCONFIRMED SEED` with the block hash
(`src/beacon.rs:1789`). It sets `lite_unconfirmed_start` to 1. A hostile anchor then chooses the
block you start from, and in sync-committee mode the first committee too. Check the logged hash
against a source you trust, and alert on the gauge.

## Trust model: state sources

| Attacker | Can | Cannot |
|---|---|---|
| A discovered or static peer that serves state | withhold, answer slowly, or send data that fails a proof. A peer whose data fails is ignored for 30 minutes (`src/net/peers.rs:60`). | make the node answer with state that does not prove against the head |
| An upstream | the same. An upstream whose answer fails a proof is not asked for 30 minutes while another upstream can answer. It also sees every account and slot you read. | make the node answer with state that does not prove against the head (`src/upstream.rs:385`) |
| A peer that receives `eth_sendRawTransaction` | drop the transaction. Nothing confirms that a peer took it. | change it: the signature covers it |
| Peers that eclipse the node (all connected peers hostile) | withhold all state and receipts, and drop your transactions | make a read give a wrong answer |

A discovered peer must have this chain's genesis and fork id, eth/68 and `snap/1`. That is a
filter, not a trust decision (`src/net/admit.rs:9`).

## What each RPC method is backed by

No method passes a source's answer through unchecked. A few answers are local estimates that no
root covers. The node counts those in `lite_answers_total{verified="false"}` (`src/rpc.rs:725`).
"Head trust" below means the answer is only as good as the head mode.

| Method | Backed by |
|---|---|
| `eth_chainId`, `net_version` | configuration. No block read. |
| `web3_clientVersion`, `web3_sha3`, `net_listening`, `net_peerCount`, `eth_accounts`, `eth_mining`, `eth_hashrate` | local constants or local computation. No block read (`src/rpc.rs:375`). |
| `eth_blockNumber`, `eth_syncing` | head trust only. No proof. |
| `eth_getBalance`, `eth_getTransactionCount`, `eth_getStorageAt`, `eth_getCode` | verified: Merkle proof or code hash against the block's state root. Head trust. |
| `eth_call`, `eth_estimateGas` | locally executed over verified state. Head trust, including the block context (timestamp, base fee, coinbase, prevrandao). |
| `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getBlockTransactionCountBy*`, `eth_getUncleCountBy*` | verified: the body matches the header's roots; the header links to the head by parent hash. Head trust. |
| `eth_getTransactionByHash`, `eth_getTransactionBy*AndIndex` | verified: taken from held bodies. Head trust. |
| `eth_getTransactionReceipt`, `eth_getBlockReceipts` | verified: receipts root. Receipts come from peers. Head trust. |
| `eth_getLogs` | verified: receipts root; the header bloom selects blocks. Head trust, including the bloom. |
| `eth_gasPrice`, `eth_maxPriorityFeePerGas` | locally computed estimate from held blocks. No root covers the result. |
| `eth_feeHistory` | locally computed from held headers and, with percentiles, verified receipts. Counted as not verified. |
| `eth_sendRawTransaction` | local checks against the verified sender account, then broadcast to at most 8 peers (`src/net/wire.rs:505`). The answered hash is not a proof of inclusion. |

## Operator guidance

### Safe defaults

* **Best:** `--head.verify=sync-committee` on 369, with the pinned checkpoint or a `--checkpoint`
  you checked against two sources. Give two or more beacon URLs that serve light-client data, for
  liveness. Add `--head.confirm=peer` with a `--peer` you run, as an independent check on each
  head.
* **Default:** quorum mode with three or more beacon URLs on different providers, the default
  majority quorum, and a `--peer` you run or trust.
* Keep the RPC and metrics on loopback. Put keys in `--beacon.url-file` and `--upstream.url-file`
  with mode `600`.
* Alert on `lite_unconfirmed_start`, `lite_proof_failures_total`, `lite_anchor_mismatch`,
  `lite_anchor_disagreements_total` and `lite_sync_too_few_signers_total`.

### What weakens the model

| Setting | Effect |
|---|---|
| One beacon URL in quorum mode | That one source chooses the head. With `--head.confirm=none` it is also an unconfirmed start. |
| `--beacon.quorum` below a majority | That many sources choose the head. The node warns. |
| Two beacon URLs in quorum mode | The default quorum is 2, so either source alone can stall the head. Use three. |
| Two URLs for one provider | They are one source. With a quorum above 1 the node refuses two URLs on one host, but it cannot see two DNS names of one provider. |
| `--head.confirm=none` in quorum mode | The beacon quorum alone chooses the head. |
| The anchor on the same host as a beacon | The anchor is no independent check. The node warns. |
| No pin, no `--checkpoint` in sync-committee mode (943 today) | The anchor chooses the first committee. |
| A `--checkpoint` from one unchecked source | That source chooses the first committee. |
| `--upstream.mode=only` or an upstream at all | No effect on correctness. The upstream sees your reads, and the URL may hold a key. |
| `--discovery=off` and no `--peer` | No effect on correctness. Reads outside held state fail, unless you give an upstream. |

### Failure behaviour

reth-lite fails closed. It stalls or answers an error. It does not serve a stale head as latest,
and it never falls back from sync-committee mode to quorum mode.

| Condition | Behaviour |
|---|---|
| No head has been followed yet | every block or state read answers `no head yet: waiting for the consensus client` |
| The head has not moved for `--head.max-age` (60 s by default), or its timestamp is older | latest and state reads answer `head is stale` (`src/rpc.rs:868`). Reads of held blocks by number or hash still answer (`src/rpc.rs:895`). |
| The head runs more than 2048 blocks past the finalized block | latest and state reads answer `not serving state: ... (finality stalled)` (`src/chain.rs:394`) |
| Quorum mode: the anchor disagrees with the held chain | the node halts all block and state reads (`src/rpc.rs:755`). It re-seeds if another source confirms the anchor; else it waits for the anchor to agree or for a restart. |
| Quorum mode, no confirmation source: the anchor is above the head | the node halts serving and keeps following heads. It serves again when the anchor agrees. |
| Sync-committee mode: fewer than two thirds sign | the head stops moving, then goes stale. `lite_sync_too_few_signers_total` counts it. |
| Sync-committee mode: no next committee at a period end | the head stops and goes stale. The log names `light_client/updates` and the period. |
| Sync-committee mode: no source serves light-client data at start | the node exits non-zero |
| A static peer vetoes or does not answer | the head does not move, then goes stale |
| A beacon source turns out to be on another chain | quorum mode: its reports are withdrawn. If the rest cannot reach the quorum, the head stalls. |
| No state source serves the needed state | `fetch`: `state unavailable`. `error` modes: `-32046` with the count of misses. |
| No peer serves receipts | `receipts unavailable` |
| A request runs across a re-seed or a halt | it answers `not serving: the chain was re-seeded during the request`, or the halt message, not a mixed answer (`src/rpc.rs:707`) |

## Known limits

* **The head is trusted in quorum mode.** A colluding beacon quorum with `--head.confirm=none`
  chooses every header field. Proofs then check against the attacker's roots.
* **Sync-committee signers are not slashed.** Two thirds of the committee can sign a false header
  at no cost. A static peer is the only extra check.
* **No execution validity proof.** No mode proves that the head block executed correctly. The
  node trusts the chain's validators (sync-committee mode) or your beacon providers (quorum mode)
  for that.
* **The checkpoint ages out.** A `--checkpoint` or a saved store older than 30 days is refused. A
  pin older than 30 days is replaced at start by the anchor's root, only when a second source
  confirms it (see above); otherwise the start is refused. The 369 pin is at slot 11486912, read on
  2026-12-30. Without a fresh pin, a new sync-committee node depends on that confirmation after
  about 2027-01-29, so each release still needs a fresh pin.
* **Chain 943 has no pin.** Sync-committee mode there bootstraps from the anchor's root unless
  you give `--checkpoint`.
* **Light-client data is scarce.** Sync-committee mode needs lighthouse-pulse with
  `--light-client-server` and the `updates` endpoint. The design doc notes that a public
  PulseChain source did not serve light-client data when it was written.
* **Deneb and Electra are not supported.** An update at a fork the binary does not know is
  refused, and the head goes stale.
* **Short windows.** State reads cover the 120 blocks below the head (`src/config.rs:965`). Blocks
  cover at most 512 below the head. Older reads answer the pruned-history error.
* **Transactions are fire-and-forget.** `eth_sendRawTransaction` keeps no pool and cannot see
  whether a peer kept the transaction.
* **Privacy.** Your state sources see the accounts and slots you read. Beacon sources see when you
  poll.

## Open questions

The code does not settle these.

1. **Fork-schedule check in quorum mode.** The per-source check in quorum mode reads the genesis
   only, not the fork schedule (`src/light_client.rs:341`). The code comment says no signature
   depends on it. It is open whether a source with the right genesis but a wrong fork schedule can
   cause harm there.
2. **Unchecked sources count at once.** In quorum mode a source whose genesis could not be read
   counts toward the quorum until its check answers. This is a choice, made 2026-12-07: one
   timeout at start must not silence a source for good, and some providers do not serve
   `/eth/v1/beacon/genesis`. With the majority quorum, one such source cannot choose a head
   alone.
3. **Wrong-chain sources in finality checks.** After the node withdraws a wrong-chain source's
   head reports, `beacons_finalized` and `anchor_confirmed` still ask every source
   (`src/beacon.rs:2043`, `src/beacon.rs:2211`). A wrong-chain block cannot match a held hash, so
   it adds no vote. This page does not claim more than that.
4. **Eclipse resistance of discovery.** The code filters discovered peers by chain, but sets no
   minimum peer count or diversity rule. An eclipse can stall reads. It cannot make them wrong. How
   easy an eclipse is on PulseChain's discv4 network is not measured here.
