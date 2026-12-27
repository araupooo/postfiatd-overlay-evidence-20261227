#!/usr/bin/env python3
"""Synthetic stdlib model of postfiatd peer overlay behaviour.

This harness does NOT execute postfiatd. It re-implements, in miniature,
decision rules read from the pinned source (handshake verification,
protocol-version negotiation, peerfinder counts/caches, message routing
gates, and resource-manager thresholds) and checks them against
hand-derived expectations. Constants mirror the pinned source; see
REPORT.md for file:line citations.
"""
import argparse, base64, hashlib, hmac, json, math, re, sys

# --- constants mirrored from pinned source ---
SUPPORTED = [(2, 1), (2, 2)]            # ProtocolVersion.cpp supportedProtocolList
CLOCK_TOLERANCE_S = 20                  # Handshake.cpp verifyHandshake
SSL_MIN_FINISHED = 12                   # Handshake.cpp hashLastMessage
OUT_PERCENT, MIN_OUT, DEFAULT_MAX_PEERS = 15, 10, 21   # peerfinder Tuning.h
MAX_CONNECT_ATTEMPTS, SECONDS_PER_CONNECT, MAX_REDIRECTS = 20, 10, 30
BACKOFF = [1, 1, 2, 3, 5, 8, 13, 21, 34, 55]
BOOTCACHE_SIZE, BOOTCACHE_PRUNE_PCT = 1000, 10
MAX_HOPS = 6
ENDPOINTS_PER_MSG = 2 * MAX_HOPS        # 12
ENDPOINTS_MAX = max(ENDPOINTS_PER_MSG * 2, 64)
REDIRECT_ENDPOINTS = 10
WARN_THRESHOLD, DROP_THRESHOLD = 5000, 25000   # resource Tuning.h
DECAY_WINDOW_S, MIN_GOSSIP = 32, 1000
FEES = {"trivialPeer": 1, "moderatePeer": 250, "heavyPeer": 2000,
        "uselessData": 150, "invalidData": 400, "malformedData": 2000,
        "invalidSignature": 2000, "warning": 4000, "drop": 6000}
TARGET_SENDQ, DROP_SENDQ, SENDQ_INTERVALS = 128, 192, 4  # overlay Tuning.h

# --- handshake model ---
def shared_value(finished_local: bytes, finished_peer: bytes):
    if len(finished_local) < SSL_MIN_FINISHED or len(finished_peer) < SSL_MIN_FINISHED:
        return None
    c1 = hashlib.sha512(finished_local).digest()
    c2 = hashlib.sha512(finished_peer).digest()
    x = bytes(a ^ b for a, b in zip(c1, c2))
    if x == bytes(64):
        return None
    return hashlib.sha512(x).digest()[:32]  # sha512Half

def sign(key: bytes, shared: bytes) -> str:
    return base64.b64encode(hmac.new(key, shared, hashlib.sha256).digest()).decode()

def verify_handshake(h, shared, network_id, public_ip, remote, own_key):
    """Return (ok, reason). Mirrors verifyHandshake check order."""
    if "Server-Domain" in h and not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", h["Server-Domain"]):
        return False, "Invalid server domain"
    if "Network-ID" in h:
        try:
            nid = int(h["Network-ID"])
        except ValueError:
            return False, "Invalid peer network identifier"
        if network_id is not None and nid != network_id:
            return False, "Peer is on a different network"
    if "Network-Time" in h:
        try:
            net = int(h["Network-Time"])
        except ValueError:
            return False, "Invalid peer clock timestamp"
        if abs(net - 1_000_000) > CLOCK_TOLERANCE_S:
            return False, "Peer clock is too far off"
    pk = h.get("Public-Key")
    if not pk or not pk.startswith("secp256k1:"):
        return False, "Bad node public key"
    if "Session-Signature" not in h:
        return False, "No session signature specified"
    expect = sign(pk.encode(), shared)
    if not hmac.compare_digest(expect, h["Session-Signature"]):
        return False, "Failed to verify session"
    if pk == own_key:
        return False, "Self connection"
    if "Local-IP" in h and remote != h["Local-IP"]:
        return False, "Incorrect Local-IP"
    if "Remote-IP" in h and public_ip and h["Remote-IP"] != public_ip:
        return False, "Incorrect Remote-IP"
    return True, pk

def parse_versions(s):
    out = []
    for tok in [t.strip() for t in s.split(",")]:
        m = re.fullmatch(r"XRPL/([2-9]|[1-9][0-9]+)\.(0|[1-9][0-9]*)", tok)
        if m:
            v = (int(m.group(1)), int(m.group(2)))
            if f"XRPL/{v[0]}.{v[1]}" == tok:
                out.append(v)
    return sorted(set(out))

def negotiate(s):
    inter = [v for v in parse_versions(s) if v in SUPPORTED]
    return max(inter) if inter else None

# --- peerfinder model ---
def out_max(max_peers):
    return max(MIN_OUT, round(max_peers * OUT_PERCENT / 100))

class Counts:
    def __init__(self, in_max, out_max_):
        self.in_max, self.out_max = in_max, out_max_
        self.in_active = self.out_active = self.fixed_active = 0
    def can_activate(self, inbound, fixed=False):
        if fixed:
            return True  # fixed peers do not count toward in/out totals
        return self.in_active < self.in_max if inbound else self.out_active < self.out_max

def bootcache_prune(size):
    if size <= BOOTCACHE_SIZE:
        return size
    return size - math.ceil(size * BOOTCACHE_PRUNE_PCT / 100)

def livecache_insert(existing_hops, new_hops):
    """Return resulting hops or None if dropped (duplicate at higher hops)."""
    if new_hops > MAX_HOPS + 1:
        return None
    if existing_hops is None:
        return new_hops
    if new_hops > existing_hops:
        return existing_hops
    return new_hops

# --- routing model ---
def relay_tx(is_pseudo, squelched, idled_recently, reduce_relay):
    if is_pseudo:
        return False
    if squelched:
        return False
    if reduce_relay and idled_recently:
        return False
    return True

def sendq_action(size, large_intervals):
    if size < TARGET_SENDQ:
        return "ok"
    if size >= DROP_SENDQ and large_intervals >= SENDQ_INTERVALS:
        return "disconnect"
    return "refuse-queries" if size >= DROP_SENDQ else "watch"

def header_bytes(compressed):
    return 10 if compressed else 6  # Message.cpp header layout comment

def endpoints_gate(tracking_converged, version, count):
    if not tracking_converged or version != 2:
        return "ignore"
    if count >= 1024:
        return "charge-useless"
    return "accept"

# --- resource model ---
def disposition(balance):
    if balance >= DROP_THRESHOLD:
        return "drop"
    if balance >= WARN_THRESHOLD:
        return "warn"
    return "ok"

def decayed(balance, elapsed_s):
    return balance * (0.5 ** (elapsed_s / DECAY_WINDOW_S))

CASES = []
def case(name, fn):
    CASES.append((name, fn))

SV = shared_value(b"A" * 32, b"B" * 32)
PK = "secp256k1:peer1"
def good_headers(**over):
    h = {"Network-ID": "7", "Network-Time": "1000005", "Public-Key": PK,
         "Session-Signature": sign(PK.encode(), SV)}
    h.update(over)
    return h
def vh(h, nid=7, pub="203.0.113.1", remote="198.51.100.2", own="secp256k1:self"):
    return verify_handshake(h, SV, nid, pub, remote, own)

# handshake (14)
case("shared-value-symmetric", lambda: shared_value(b"A"*32, b"B"*32) == shared_value(b"B"*32, b"A"*32))
case("shared-value-32-bytes", lambda: len(SV) == 32)
case("shared-value-short-finished-rejected", lambda: shared_value(b"A"*11, b"B"*32) is None)
case("shared-value-identical-finished-rejected", lambda: shared_value(b"A"*32, b"A"*32) is None)
case("shared-value-mitm-differs", lambda: shared_value(b"A"*32, b"C"*32) != SV)
case("handshake-good-accepted", lambda: vh(good_headers())[0])
case("handshake-network-mismatch", lambda: vh(good_headers(**{"Network-ID": "8"}))[1] == "Peer is on a different network")
case("handshake-network-id-junk", lambda: vh(good_headers(**{"Network-ID": "x"}))[1] == "Invalid peer network identifier")
case("handshake-clock-21s-rejected", lambda: vh(good_headers(**{"Network-Time": "1000021"}))[1] == "Peer clock is too far off")
case("handshake-clock-20s-accepted", lambda: vh(good_headers(**{"Network-Time": "1000020"}))[0])
case("handshake-missing-signature", lambda: vh({k: v for k, v in good_headers().items() if k != "Session-Signature"})[1] == "No session signature specified")
case("handshake-bad-signature", lambda: vh(good_headers(**{"Session-Signature": sign(b"other", SV)}))[1] == "Failed to verify session")
case("handshake-self-connection", lambda: vh(good_headers(), own=PK)[1] == "Self connection")
case("handshake-wrong-local-ip", lambda: vh(good_headers(**{"Local-IP": "198.51.100.9"}))[1] == "Incorrect Local-IP")
case("handshake-wrong-remote-ip", lambda: vh(good_headers(**{"Remote-IP": "203.0.113.9"}))[1] == "Incorrect Remote-IP")
case("handshake-bad-server-domain", lambda: vh(good_headers(**{"Server-Domain": "not a domain!"}))[1] == "Invalid server domain")
# protocol version (6)
case("negotiate-highest-common", lambda: negotiate("XRPL/2.1, XRPL/2.2") == (2, 2))
case("negotiate-older-only", lambda: negotiate("XRPL/2.1") == (2, 1))
case("negotiate-no-common", lambda: negotiate("XRPL/3.0") is None)
case("parse-rejects-leading-zero", lambda: parse_versions("XRPL/02.1") == [])
case("parse-dedupes-sorts", lambda: parse_versions("XRPL/2.2, XRPL/2.1, XRPL/2.2") == [(2, 1), (2, 2)])
case("parse-rejects-major-1", lambda: parse_versions("XRPL/1.9") == [])
# peerfinder (12)
case("out-max-default-floor", lambda: out_max(DEFAULT_MAX_PEERS) == MIN_OUT)
case("out-max-100-peers", lambda: out_max(100) == 15)
case("counts-inbound-cap", lambda: (lambda c: (setattr(c, "in_active", 5), not c.can_activate(True))[1])(Counts(5, 10)))
case("counts-outbound-room", lambda: Counts(5, 10).can_activate(False))
case("counts-fixed-bypasses-cap", lambda: (lambda c: (setattr(c, "out_active", 10), c.can_activate(False, fixed=True))[1])(Counts(5, 10)))
case("backoff-fibonacci", lambda: BACKOFF == [1,1,2,3,5,8,13,21,34,55] and all(BACKOFF[i]==BACKOFF[i-1]+BACKOFF[i-2] for i in range(2,10)))
case("bootcache-no-prune-at-1000", lambda: bootcache_prune(1000) == 1000)
case("bootcache-prune-10pct", lambda: bootcache_prune(1100) == 990)
case("livecache-new-insert", lambda: livecache_insert(None, 3) == 3)
case("livecache-higher-hops-duplicate-kept-low", lambda: livecache_insert(2, 5) == 2)
case("livecache-lower-hops-reinsert", lambda: livecache_insert(5, 2) == 2)
case("livecache-beyond-max-hops-dropped", lambda: livecache_insert(None, MAX_HOPS + 2) is None)
case("endpoints-per-msg-12", lambda: ENDPOINTS_PER_MSG == 12 and ENDPOINTS_MAX == 64 and REDIRECT_ENDPOINTS == 10)
case("connect-attempts-cap", lambda: MAX_CONNECT_ATTEMPTS == 20 and SECONDS_PER_CONNECT == 10 and MAX_REDIRECTS == 30)
# routing (10)
case("relay-normal-tx", lambda: relay_tx(False, False, False, True))
case("relay-pseudo-tx-blocked", lambda: not relay_tx(True, False, False, False))
case("relay-squelched-blocked", lambda: not relay_tx(False, True, False, False))
case("relay-reduce-idled-suppressed", lambda: not relay_tx(False, False, True, True))
case("relay-no-reduce-idled-relayed", lambda: relay_tx(False, False, True, False))
case("sendq-under-target-ok", lambda: sendq_action(127, 9) == "ok")
case("sendq-at-drop-refuses", lambda: sendq_action(192, 1) == "refuse-queries")
case("sendq-sustained-disconnects", lambda: sendq_action(200, 4) == "disconnect")
case("message-header-sizes", lambda: header_bytes(False) == 6 and header_bytes(True) == 10)
case("endpoints-gate-version", lambda: endpoints_gate(True, 1, 5) == "ignore")
case("endpoints-gate-oversize", lambda: endpoints_gate(True, 2, 1024) == "charge-useless")
case("endpoints-gate-accept", lambda: endpoints_gate(True, 2, 12) == "accept")
# resource (10)
case("disposition-ok", lambda: disposition(4999) == "ok")
case("disposition-warn-at-5000", lambda: disposition(5000) == "warn")
case("disposition-drop-at-25000", lambda: disposition(25000) == "drop")
case("fee-heavy-peer-x13-drops", lambda: disposition(13 * FEES["heavyPeer"]) == "drop")
case("fee-invalid-signature-x3-warns", lambda: disposition(3 * FEES["invalidSignature"]) == "warn")
case("fee-warning-itself-below-warn", lambda: FEES["warning"] < WARN_THRESHOLD)
case("decay-halves-per-window", lambda: abs(decayed(8000, 32) - 4000) < 1e-9)
case("decay-two-windows-quarters", lambda: abs(decayed(8000, 64) - 2000) < 1e-9)
case("gossip-minimum", lambda: MIN_GOSSIP == 1000 and disposition(MIN_GOSSIP) == "ok")
case("malformed-endpoints-charge-scales", lambda: 3 * FEES["invalidData"] == 1200)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out")
    ap.add_argument("--log-out")
    args = ap.parse_args()
    results, lines = [], []
    lines.append("synthetic overlay harness: stdlib model, does NOT execute postfiatd")
    for name, fn in CASES:
        try:
            ok = bool(fn())
        except Exception as exc:  # noqa: BLE001
            ok, name = False, f"{name} (error: {exc})"
        results.append({"case": name, "pass": ok})
        lines.append(f"{'PASS' if ok else 'FAIL'} {name}")
    passed = sum(r["pass"] for r in results)
    digest = hashlib.sha256(json.dumps(results, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    lines.append(f"passed {passed}/{len(results)}")
    lines.append(f"digest sha256:{digest}")
    payload = {"harness": "synthetic-stdlib-model", "executes_postfiatd": False,
               "passed": passed, "total": len(results), "digest_sha256": digest,
               "results": results}
    log = "\n".join(lines) + "\n"
    sys.stdout.write(log)
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.log_out:
        with open(args.log_out, "w") as f:
            f.write(log)
    return 0 if passed == len(results) else 1

if __name__ == "__main__":
    raise SystemExit(main())
