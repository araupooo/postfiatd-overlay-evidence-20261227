# postfiatd peer overlay: handshake, peer discovery, message routing, resource manager

Pinned source commit `0085a1ff885d6a446369cf73a4430f75af22be55`, read
statically (grep with line numbers; nothing from the tree was executed).
All citations are `path:line` in that tree. The accompanying harness is
a synthetic Python stdlib model of the decision rules below; it does
not execute postfiatd. Result: 58/58 cases pass, digest
`sha256:95a318c7dadc03d9a2b11c8810a8399c6e201cdef5c4cc796c3089ab67c53b5e`
(full digest in `logs/harness.log` / `logs/harness.json`).

## 1. Handshake

The peer link is an HTTP upgrade over TLS. `makeRequest`
(`src/xrpld/overlay/detail/Handshake.cpp:365`) sends `Upgrade:
XRPL/2.1, XRPL/2.2`, `Connection: Upgrade`, `Connect-As: Peer`, a
`Crawl` public/private flag, and an `X-Protocol-Ctl` feature header
(compression, ledger replay, tx/validation reduce-relay).
`makeResponse` (`Handshake.cpp:392`) answers `101 Switching Protocols`
and calls `buildHandshake` (`Handshake.cpp:178`), which inserts
`Network-ID` (if configured), `Network-Time`, `Public-Key` (base58
node identity), `Session-Signature`, `Instance-Cookie`, optional
`Server-Domain`, `Remote-IP`/`Local-IP`, and closed/previous ledger
hashes.

The anti-MITM core is the shared value. `hashLastMessage`
(`Handshake.cpp:128`) SHA-512-hashes each side's TLS Finished message
(rejecting lengths under 12 bytes, `Handshake.cpp:130`), and
`makeSharedValue` (`Handshake.cpp:146`) XORs the two cookies, rejects
an all-zero result (identical Finished messages, `Handshake.cpp:167`),
and returns `sha512Half` of the XOR (`Handshake.cpp:174`). Both ends
of a genuine end-to-end TLS session derive the same value; a proxy
terminating two sessions produces different values on each leg.
`buildHandshake` signs that value with the node identity key
(`Handshake.cpp:203`).

`verifyHandshake` (`Handshake.cpp:227`) checks, in order: server-domain
form; `Network-ID` parse and match ("Peer is on a different network");
`Network-Time` within a 20-second tolerance (`Handshake.cpp:268`,
"Peer clock is too far off"); a parseable secp256k1 `Public-Key`;
presence of `Session-Signature` and `verifyDigest` against the shared
value ("Failed to verify session", `Handshake.cpp:319`) — this proves
both private-key possession and end-to-end TLS; self-connection
rejection (`Handshake.cpp:323`); and `Local-IP`/`Remote-IP`
consistency with the observed socket address. Any failure throws and
the upgrade is refused.

Protocol versions: supported list is exactly `{2,1}, {2,2}`
(`src/xrpld/overlay/detail/ProtocolVersion.cpp:42`), kept sorted by a
static assert. `parseProtocolVersions` (`ProtocolVersion.cpp:81`)
accepts only `XRPL/<major>=2+>.<minor>` with no leading zeros,
round-trips each token through `to_string`, then sorts and dedupes.
`negotiateProtocolVersion` (`ProtocolVersion.cpp:128`) picks the
largest version in the intersection, or none.

Harness coverage: shared-value symmetry/MITM divergence/short and
identical Finished rejection, every `verifyHandshake` rejection above
including the 20 s boundary (20 s accepted, 21 s rejected), and
version parse/negotiate edge cases (leading zero, major 1, duplicates).

## 2. Peer discovery (peerfinder)

Connection policy constants live in
`src/xrpld/peerfinder/detail/Tuning.h`: connect batches every 10 s
(`:40`), at most 20 simultaneous attempts (`:44`), outbound share 15%
of `maxPeers` (`:52`) with a hard minimum of 10 outbound (`:59`),
default `maxPeers` 21 (`:63`), at most 30 redirects accepted per
connection (`:70`, anti-flooding of the address caches). Fixed-peer
reconnect backoff is Fibonacci 1,1,2,3,5,8,13,21,34,55 seconds
(`Tuning.h:79`).

`Counts` (`src/xrpld/peerfinder/detail/Counts.h:33`) tracks
inbound/outbound/fixed active slots against their maxima;
`can_activate` (`Counts.h:70`) admits a slot only below its cap, and
fixed peers do not count toward inbound/outbound totals
(`Counts.h:186`, `Counts.h:218`), so operator-configured peers are
never starved by opportunistic ones. `Logic::autoconnect`
(`src/xrpld/peerfinder/detail/Logic.h:493`) fills fixed slots first,
then outbound from handouts/bootcache/livecache.

Two caches feed discovery. The bootcache
(`src/xrpld/peerfinder/detail/Bootcache.cpp:112`) persists endpoints
with a valence score (success/failure), prunes 10% when above 1000
entries (`Tuning.h:90`), and cools down 60 s between database writes.
The livecache (`src/xrpld/peerfinder/detail/Livecache.h:197`) holds
gossiped endpoints by hop count: `maxHops` 6 (`Tuning.h:110`), 12
endpoints per `mtENDPOINTS` message (`Tuning.h:113`), at most 64
accepted (`Tuning.h:116`), 10 offered on redirect (`Tuning.h:120`),
30 s TTL. Duplicate inserts at higher hops are dropped; a lower-hop
sighting reinserts the endpoint closer (`Livecache.h:451`).

Endpoint gossip is gated on the receiving side in
`PeerImp::onMessage(TMEndpoints)`
(`src/xrpld/overlay/detail/PeerImp.cpp:1268`): ignored unless the
node is tracking-converged and message version is 2
(`PeerImp.cpp:1272`); 1024+ endpoints charges `feeUselessData`
(`PeerImp.cpp:1279`); each malformed endpoint charges
`feeInvalidData` (400) without discarding the valid remainder
(`PeerImp.cpp:1317`); a hops=0 endpoint is rewritten to the observed
socket address before storage (`PeerImp.cpp:1305`).

Harness coverage: outbound floor/percent, inbound cap, fixed bypass,
backoff sequence, bootcache prune boundary, livecache hop rules,
endpoint-count constants and the TMEndpoints gate.

## 3. Message routing

Wire framing is in `src/xrpld/overlay/detail/Message.cpp`: a 6-byte
header uncompressed, 10 bytes when LZ4-compressed (first bit flags
compression, next three bits identify the algorithm, remaining bits
carry type/length and, compressed, the uncompressed size;
`Message.cpp:157`). Compression is computed once per message and
shared across peers (`src/xrpld/overlay/Message.h:133`).

Inbound dispatch is per-type `PeerImp::onMessage` overloads
(`PeerImp.cpp:1128` manifests, `:1159` ping, `:1196` cluster, `:1268`
endpoints, `:1325` transaction, `:1472` get-ledger, `:1785` proposal,
`:1906` status change, `:2368` validator list, `:2437` validation,
`:2577` object-by-hash, `:2829` squelch, and more), with a per-message
resource fee accumulated in `fee_` and charged at `onMessageEnd`
(`PeerImp.cpp:1119`). Unknown types hit `onMessageUnknown`
(`PeerImp.cpp:1070`).

Outbound fan-out is in `OverlayImpl`
(`src/xrpld/overlay/detail/OverlayImpl.cpp`): `broadcast` for
proposals (`:1203`) and validations (`:1229`) sends to every peer;
`relay` for transactions (`:1266`) refuses pseudo-transactions
(`OverlayImpl.cpp:1278`) and, under tx reduce-relay, sends to all
feature-disabled peers plus a random subset of enabled ones
(`OverlayImpl.cpp:1322`), with have-transactions gossip filling gaps.
Squelch (`src/xrpld/overlay/Squelch.h:54`) lets a validator suppress
its own proposal/validation relay through a peer for a bounded
duration; invalid durations charge `feeInvalidData`
(`PeerImp.cpp:2866`), and a validator's squelch of itself is discarded
(`PeerImp.cpp:2857`). Reduce-relay suppression also drops messages
already relayed within the IDLED window (`PeerImp.cpp:1850`).

Backpressure: each peer has a send queue with target 128, drop 192,
and disconnect after 4 sustained-large intervals
(`src/xrpld/overlay/detail/Tuning.h:46`); `PeerImp::send` accounting
is at `PeerImp.cpp:273`. Idle peers are checked every 4 s
(`Tuning.h:58`).

Harness coverage: relay gates (pseudo-tx, squelch, reduce-relay idle
suppression on/off), send-queue thresholds, header sizes, endpoint
gate (above).

## 4. Resource manager

Every consumer (peer, RPC client) carries an exponentially decaying
balance: `DecayingSample<32>` local balance plus imported remote
balance (`include/xrpl/resource/detail/Entry.h:74`). Thresholds are
warn at 5000, drop at 25000, decay window 32 s, gossip minimum 1000
(`include/xrpl/resource/detail/Tuning.h:31`). `disposition`
(`include/xrpl/resource/detail/Logic.h:389`) maps balance to
ok/warn/drop; `warn` charges `feeWarning` 4000 once per warning
(`Logic.h:484`) and `disconnect` charges `feeDrop` 6000
(`Logic.h:508`). Balances at or above 1000 are gossiped to cluster
peers and imported as remote balance (`Logic.h:269`), so abuse seen
by one node raises the consumer's balance elsewhere; gossip expires
after 30 s, table entries after 300 s (`Tuning.h:48`).

Fee schedule (`src/libxrpl/resource/Fees.cpp`): trivial peer request
1 (`:39`), moderate 250 (`:40`), heavy 2000 (`:41`), useless data
150, invalid data 400, malformed data 2000, invalid signature 2000,
warning 4000 (`:43`), drop 6000 (`:44`). In the overlay,
`PeerImp::charge` (`PeerImp.cpp:357`) applies the fee and, on a drop
disposition, fails the connection with "charge: Resources"
(`PeerImp.cpp:371`) — charging and disconnect enforcement happen
together on the peer strand. Arithmetic consequences: 13 heavy peer
requests (26000) cross the drop threshold; 3 invalid signatures
(6000) cross warn; a warning fee alone (4000) stays below warn, so
warnings cannot self-escalate without further load.

Harness coverage: disposition boundaries (4999/5000/25000), fee
multiples crossing thresholds, decay halving per 32 s window, gossip
minimum, malformed-endpoint charge scaling.

## 5. Method and limits

Source was read statically at the pinned commit; file hashes for the
eight load-bearing files are checked by
`scripts/verify-upstream-pin.sh`. The harness models decision rules
and constants only — it does not execute postfiatd, open sockets, or
validate TLS, protobuf, or scheduler behaviour. Where the model
simplifies (HMAC instead of secp256k1 signing, boolean IP checks),
the checked property is the control-flow outcome, not the primitive.
